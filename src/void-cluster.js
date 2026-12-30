import cluster from 'node:cluster';
import os from 'node:os';

export const VoidHardware = Object.freeze({
  profile() {
    const cores = typeof os.availableParallelism === 'function'
      ? os.availableParallelism()
      : (os.cpus()?.length || 1);
    const totalMemMb = Math.floor(os.totalmem() / (1024 * 1024));
    const arch = process.arch;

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

export class VoidCluster {
  constructor(options = {}) {
    const hw = VoidHardware.profile();
    this.workersCount = Math.max(1, options.workers ?? hw.recommendedWorkers);
    this.autoRestart = options.autoRestart ?? true;
    this.maxRestarts = options.maxRestarts ?? 10;
    this.restartWindowMs = options.restartWindowMs ?? 600_000;
    this._restarts = 0;
    this._windowStart = Date.now();
    this._shuttingDown = false;
  }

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

  attachShield(shield) {
    this._sharedShield = shield;
    return this;
  }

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
