/**
 * voidsociety Real-Time Latency Histogram & Throughput Telemetry.
 * Tracks P50, P95, P99, min, max, and average request latency using a fixed ring buffer.
 */
export class VoidTelemetry {
  /**
   * @param {number} [sampleSize=1024]
   */
  constructor(sampleSize = 1024) {
    this.sampleSize = sampleSize;
    this._samples = new Float64Array(sampleSize);
    this._cursor = 0;
    this._count = 0;
    this._startedAt = Date.now();
    this._totalCompleted = 0;
  }

  /**
   * Records a request duration in milliseconds.
   * @param {number} durationMs
   */
  record(durationMs) {
    this._samples[this._cursor] = durationMs;
    this._cursor = (this._cursor + 1) % this.sampleSize;
    if (this._count < this.sampleSize) this._count += 1;
    this._totalCompleted += 1;
  }

  /**
   * Computes latency percentiles and throughput snapshot.
   */
  snapshot() {
    if (this._count === 0) {
      return {
        samples: 0,
        totalCompleted: 0,
        rps: 0,
        minMs: 0,
        avgMs: 0,
        p50Ms: 0,
        p95Ms: 0,
        p99Ms: 0,
        maxMs: 0
      };
    }

    const slice = Array.from(this._samples.subarray(0, this._count)).sort((a, b) => a - b);
    const sum = slice.reduce((acc, v) => acc + v, 0);
    const pick = (q) => slice[Math.min(slice.length - 1, Math.floor(q * (slice.length - 1)))];
    const elapsedSec = Math.max(0.001, (Date.now() - this._startedAt) / 1000);
    const round = (n) => Number(n.toFixed(3));

    return {
      samples: this._count,
      totalCompleted: this._totalCompleted,
      rps: Number((this._totalCompleted / elapsedSec).toFixed(2)),
      minMs: round(slice[0]),
      avgMs: round(sum / slice.length),
      p50Ms: round(pick(0.5)),
      p95Ms: round(pick(0.95)),
      p99Ms: round(pick(0.99)),
      maxMs: round(slice[slice.length - 1])
    };
  }
}
