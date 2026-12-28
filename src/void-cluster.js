import cluster from 'node:cluster';
import os from 'node:os';

/**
 * Inspects host hardware (CPU cores, architecture, RAM) and computes optimal
 * voidh2 concurrency and memory boundaries without bloating the process.
 */
export const VoidHardware = Object.freeze({
  /**
   * Returns a compact hardware & optimal voidh2 tuning profile.
   */
  profile() {
    const cores = typeof os.availableParallelism === 'function'
      ? os.availableParallelism()
      : (os.cpus()?.length || 1);
    const totalMemMb = Math.floor(os.totalmem() / (1024 * 1024));
    const arch = process.arch;

    // Keep per-worker session memory bounded so N workers never exceed ~25% of system RAM
    const perWorkerSessionMemMb = Math.max(8, Math.min(64, Math.floor((totalMemMb * 0.25) / cores)));

    return {
      cores,
      arch,
      platform: process.platform,
      totalMemMb,
      recommendedWorkers: cores,
      recommendedMaxSessionMemoryMb: perWorkerSessionMemMb,
      recommendedClientConnections: Math.min(8, Math.max(2, cores))
    };
  }
});

/**
 * Zero-bloat multi-core HTTP/2 cluster orchestrator for voidh2.
 * Distributes work across CPU cores with automatic worker recovery and clean shutdown.
 */
export class VoidCluster {
  /**
   * @param {object} [options]
   * @param {number} [options.workers] - Number of workers (defaults to available CPU cores).
   * @param {boolean} [options.autoRestart=true] - Respawn crashed workers with backoff.
   * @param {number} [options.maxRestarts=10] - Max restarts per worker window before halting.
   */
  constructor(options = {}) {
    const hw = VoidHardware.profile();
    this.workersCount = Math.max(1, options.workers ?? hw.recommendedWorkers);
    this.autoRestart = options.autoRestart ?? true;
    this.maxRestarts = options.maxRestarts ?? 10;
    this.restartWindowMs = options.restartWindowMs ?? 600_000; // 10 min window
    this._restarts = 0;
    this._windowStart = Date.now();
    this._shuttingDown = false;
  }

  /**
   * Starts the cluster: primary forks `workersCount` processes; each worker runs `workerFn`.
   * @param {() => Promise<unknown>|unknown} workerFn
   * @returns {Promise<{ role: 'primary'|'worker', workers: number }>}
   */
  async start(workerFn) {
    if (!cluster.isPrimary) {
      await workerFn();
      return { role: 'worker', workers: 1 };
    }

    for (let i = 0; i < this.workersCount; i++) {
      cluster.fork();
    }

    if (this._sharedShield) {
      cluster.on('message', (worker, msg) => {
        if (msg && msg.type === 'void:shield:consume' && typeof msg.key === 'string') {
          const remaining = this._sharedShield.consume(msg.key);
          if (worker.isConnected()) {
            worker.send({ type: 'void:shield:ack', id: msg.id, remaining });
          }
        }
      });
    }

    cluster.on('exit', (_worker, code) => {
      if (this._shuttingDown || !this.autoRestart || code === 0) return;
      const now = Date.now();
      if (now - this._windowStart > this.restartWindowMs) {
        this._windowStart = now;
        this._restarts = 0;
      }
      if (this._restarts >= this.maxRestarts) return;
      this._restarts += 1;
      const timer = setTimeout(() => {
        if (!this._shuttingDown) cluster.fork();
      }, Math.min(2000, 100 * this._restarts));
      timer.unref?.();
    });

    return { role: 'primary', workers: this.workersCount };
  }

  /**
   * Attaches a central `VoidShield` instance on the primary process so all workers
   * share a unified rate-limit state over zero-dependency Node.js IPC.
   * @param {import('./void-shield.js').VoidShield} shield
   * @returns {this}
   */
  attachShield(shield) {
    this._sharedShield = shield;
    return this;
  }

  /**
   * Worker-side helper that queries the primary's shared `VoidShield` over IPC.
   * Falls back to local execution when running outside a cluster worker.
   * @param {string} key
   * @param {import('./void-shield.js').VoidShield} [localFallback]
   * @returns {Promise<number>}
   */
  static consumeShared(key, localFallback) {
    if (cluster.isPrimary || typeof process.send !== 'function') {
      return Promise.resolve(localFallback ? localFallback.consume(key) : 1);
    }
    return new Promise((resolve) => {
      const id = `${process.pid}-${Math.random().toString(36).slice(2, 10)}`;
      const timer = setTimeout(() => {
        process.off('message', onMsg);
        resolve(localFallback ? localFallback.consume(key) : 1);
      }, 250);
      timer.unref?.();

      const onMsg = (msg) => {
        if (msg && msg.type === 'void:shield:ack' && msg.id === id) {
          clearTimeout(timer);
          process.off('message', onMsg);
          resolve(msg.remaining);
        }
      };
      process.on('message', onMsg);
      process.send({ type: 'void:shield:consume', id, key });
    });
  }

  /**
   * Gracefully shuts down all cluster workers without leaving dangling handles.
   * @param {number} [timeoutMs=5000]
   */
  async shutdown(timeoutMs = 5000) {
    if (!cluster.isPrimary) return;
    this._shuttingDown = true;

    const workers = Object.values(cluster.workers ?? {}).filter(Boolean);
    await Promise.all(
      workers.map(
        (w) =>
          new Promise((resolve) => {
            const force = setTimeout(() => {
              if (!w.isDead()) w.kill('SIGKILL');
              resolve();
            }, timeoutMs);
            force.unref?.();

            w.once('exit', () => {
              clearTimeout(force);
              resolve();
            });
            w.disconnect();
          })
      )
    );
  }
}
