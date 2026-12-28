/**
 * voidsociety Autonomous HTTP/2 Adaptive Flow-Control Tuner.
 * Dynamically scales `initialWindowSize`, `maxFrameSize`, and `maxConcurrentStreams`
 * based on active stream pressure, PING RTT, and Node.js heap utilization.
 */
export class VoidAdaptiveTuner {
  /**
   * @param {import('./server.js').VoidH2Server} server
   * @param {object} [options]
   * @param {number} [options.intervalMs=15000]
   * @param {number} [options.highLoadStreams=200]
   * @param {number} [options.memoryPressureMb=512]
   */
  constructor(server, options = {}) {
    this.server = server;
    this.intervalMs = options.intervalMs ?? 15_000;
    this.highLoadStreams = options.highLoadStreams ?? 200;
    this.memoryPressureMb = options.memoryPressureMb ?? 512;
    this._timer = null;
    this.lastAdjustment = null;
  }

  /**
   * Evaluates current server telemetry and returns recommended SETTINGS adjustments (if any).
   */
  evaluate() {
    const m = this.server.metrics();
    const rssMb = process.memoryUsage().rss / (1024 * 1024);
    const current = this.server.settings;
    const patch = {};

    if (rssMb > this.memoryPressureMb) {
      // Conserve memory under high RSS pressure
      if ((current.initialWindowSize ?? 65535) > 65535) {
        patch.initialWindowSize = 65535;
      }
      if ((current.maxConcurrentStreams ?? 1000) > 128) {
        patch.maxConcurrentStreams = 128;
      }
    } else if (m.activeStreams >= this.highLoadStreams || (m.avgPingRttMs !== null && m.avgPingRttMs > 100)) {
      // High concurrency / higher RTT -> widen flow-control window to avoid BDP stalls
      if ((current.initialWindowSize ?? 65535) < 1048576) {
        patch.initialWindowSize = 1048576;
      }
      if ((current.maxFrameSize ?? 16384) < 32768) {
        patch.maxFrameSize = 32768;
      }
    }

    if (Object.keys(patch).length > 0) {
      this.server.updateSettings(patch);
      this.lastAdjustment = { at: Date.now(), reason: rssMb > this.memoryPressureMb ? 'MEMORY_PRESSURE' : 'HIGH_CONCURRENCY', patch };
      return this.lastAdjustment;
    }
    return null;
  }

  start() {
    if (this._timer) return;
    this._timer = setInterval(() => this.evaluate(), this.intervalMs);
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}
