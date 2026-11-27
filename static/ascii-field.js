/*
 * ZeroGate ASCII field: a mountain of glyphs that behaves like water under the cursor.
 * A 2D wave equation runs on a grid of character cells; the wave height is added to the
 * base profile and mapped to a density ramp. Only the canvas redraws, nothing in the layout moves.
 *
 *   new AsciiField(canvasElement, { peaks: [[0.25, 0.6, 0.12], ...], chaos: 0 })
 */
(function () {
  const RAMP = " `.'^:;Il!i><~+_-?][}{1)(|\\/tfjrxnuvczXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$";
  const CELL_W = 14, CELL_H = 20, DAMPING = 0.96;

  function hash(a, b) { const s = Math.sin(a * 127.1 + b * 311.7) * 43758.5453; return s - Math.floor(s); }

  class AsciiField {
    constructor(canvas, opts = {}) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.peaks = opts.peaks || [[0.25, 0.6, 0.12], [0.55, 0.9, 0.1], [0.85, 0.7, 0.09]];
      this.chaos = opts.chaos || 0;
      this.color = opts.color || "#C9C9C9";
      this.ink = opts.ink || "#767676";
      this.reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      this.pointer = null;      // smoothed pointer, in cells
      this.target = null;       // raw pointer, in cells
      this.t = 0;
      this.resize = this.resize.bind(this);
      this.frame = this.frame.bind(this);
      new ResizeObserver(this.resize).observe(canvas);
      this.resize();
      this.bind();
      if (this.reduced) this.draw(); else requestAnimationFrame(this.frame);
    }

    resize() {
      const dpr = window.devicePixelRatio || 1;
      const { width, height } = this.canvas.getBoundingClientRect();
      this.canvas.width = Math.round(width * dpr);
      this.canvas.height = Math.round(height * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.cols = Math.ceil(width / CELL_W);
      this.rows = Math.ceil(height / CELL_H);
      const n = this.cols * this.rows;
      this.cur = new Float32Array(n);
      this.prev = new Float32Array(n);
      this.ctx.font = '14px ui-monospace, "SF Mono", "Geist Mono", Menlo, monospace';
      this.ctx.textBaseline = "top";
      if (this.reduced) this.draw();
    }

    bind() {
      const toCell = (e) => {
        const r = this.canvas.getBoundingClientRect();
        return { x: (e.clientX - r.left) / CELL_W, y: (e.clientY - r.top) / CELL_H };
      };
      const canHover = window.matchMedia("(hover: hover)").matches;
      if (canHover) {
        this.canvas.addEventListener("pointermove", (e) => { this.target = toCell(e); if (!this.pointer) this.pointer = { ...this.target }; });
        this.canvas.addEventListener("pointerleave", () => { this.target = null; this.pointer = null; });
      }
      // touch, pen and click: one drop
      this.canvas.addEventListener("pointerdown", (e) => { const c = toCell(e); this.drop(c.x, c.y, 6); });
    }

    drop(x, y, strength) {
      const cx = Math.round(x), cy = Math.round(y);
      for (let dy = -1; dy <= 1; dy++) for (let dx = -2; dx <= 2; dx++) {
        const gx = cx + dx, gy = cy + dy;
        if (gx < 1 || gy < 1 || gx >= this.cols - 1 || gy >= this.rows - 1) continue;
        const fall = 1 - (Math.abs(dx) / 3 + Math.abs(dy) / 2) * 0.5;
        this.cur[gy * this.cols + gx] -= strength * fall;
      }
    }

    step() {
      const { cols, rows, cur, prev } = this;
      for (let y = 1; y < rows - 1; y++) for (let x = 1; x < cols - 1; x++) {
        const i = y * cols + x;
        const next = (cur[i - 1] + cur[i + 1] + cur[i - cols] + cur[i + cols]) / 2 - prev[i];
        prev[i] = next * DAMPING;
      }
      this.cur = prev; this.prev = cur;
    }

    frame() {
      this.t += 1 / 60;
      if (this.target) {
        // ease the pointer so fast flicks draw a smooth wake instead of dots
        const p = this.pointer;
        const vx = (this.target.x - p.x) * 0.35, vy = (this.target.y - p.y) * 0.35;
        p.x += vx; p.y += vy;
        const speed = Math.min(Math.hypot(vx, vy), 3);
        if (speed > 0.02) this.drop(p.x, p.y, 1.2 + speed * 1.6);
      }
      this.step();
      this.draw();
      requestAnimationFrame(this.frame);
    }

    draw() {
      const { ctx, cols, rows, cur } = this;
      const w = cols * CELL_W, h = rows * CELL_H;
      ctx.clearRect(0, 0, w, h);
      const drift = this.reduced ? 0 : this.t * 0.004;
      const faint = [], strong = [];
      for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
        const u = c / cols + drift;
        let peak = 0.15;
        for (const [px, ph, pw] of this.peaks) {
          const du = ((u - px + 1.5) % 1) - 0.5; // wrap so the drift loops seamlessly
          peak = Math.max(peak, ph * Math.exp(-(du * du) / (2 * pw * pw)));
        }
        const wave = cur[r * cols + c];
        let d = (peak - (1 - r / rows)) * 2.6 + (hash(c, r) - 0.5) * (0.3 + this.chaos * 1.4) - wave * 0.22;
        if (this.chaos) d += Math.sin(c * 0.9 + r * 1.7 + this.t) * this.chaos * 0.7;
        if (d <= 0) continue;
        const ch = RAMP[Math.min(RAMP.length - 1, Math.floor(d * RAMP.length * 0.4) + 1)];
        (Math.abs(wave) > 0.6 ? strong : faint).push(ch, c * CELL_W, r * CELL_H);
      }
      ctx.fillStyle = this.color;
      for (let i = 0; i < faint.length; i += 3) ctx.fillText(faint[i], faint[i + 1], faint[i + 2]);
      ctx.fillStyle = this.ink;
      for (let i = 0; i < strong.length; i += 3) ctx.fillText(strong[i], strong[i + 1], strong[i + 2]);
    }
  }

  window.AsciiField = AsciiField;
})();
