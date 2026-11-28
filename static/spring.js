/* ZeroGate spring helper: tiny, interruptible, velocity-preserving.
   Spring.to(el, { y: 0, opacity: 1, scaleX: 0.42 }, { duration: 0.3, bounce: 0 })
   - Starts from the element's CURRENT animated value and velocity, so a new call mid-flight retargets smoothly.
   - duration is the visual duration (seconds) and bounce 0 means critically damped (no overshoot).
   - With "reduce motion" on, values jump to the target (opacity still changes, nothing moves). */
(function () {
  var mq = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };
  var states = new WeakMap();
  var DEFAULTS = { x: 0, y: 0, scale: 1, scaleX: 1, opacity: 1 };

  function apply(el, v) {
    el.style.transform = "translate(" + v.x + "px," + v.y + "px) scale(" + v.scale + ") scaleX(" + v.scaleX + ")";
    el.style.opacity = v.opacity;
  }

  function state(el) {
    var s = states.get(el);
    if (!s) {
      s = { v: {}, vel: {}, target: {}, raf: 0, cfg: null };
      for (var k in DEFAULTS) { s.v[k] = DEFAULTS[k]; s.vel[k] = 0; s.target[k] = DEFAULTS[k]; }
      states.set(el, s);
    }
    return s;
  }

  function to(el, target, opts) {
    if (!el) return;
    opts = opts || {};
    var s = state(el), k;
    for (k in target) { s.target[k] = target[k]; if (opts.from && k in opts.from) { s.v[k] = opts.from[k]; s.vel[k] = 0; } }
    if (opts.velocity) for (k in opts.velocity) s.vel[k] = opts.velocity[k];
    if (mq.matches) { for (k in target) { s.v[k] = target[k]; s.vel[k] = 0; } apply(el, s.v); return; }
    var d = Math.max(0.05, opts.duration || 0.3), bounce = Math.min(0.9, Math.max(0, opts.bounce || 0));
    var stiffness = Math.pow((2 * Math.PI) / d, 2), damping = (1 - bounce) * 2 * Math.sqrt(stiffness);
    s.cfg = { k: stiffness, c: damping };
    if (s.raf) return; // already running: it picks up the new target and config on the next frame
    var last = performance.now();
    function frame(now) {
      var dt = Math.min(0.064, (now - last) / 1000); last = now;
      var steps = Math.ceil(dt / 0.004), h = dt / steps, moving = false;
      for (var i = 0; i < steps; i++) {
        for (var p in s.target) {
          var a = -s.cfg.k * (s.v[p] - s.target[p]) - s.cfg.c * s.vel[p];
          s.vel[p] += a * h; s.v[p] += s.vel[p] * h;
        }
      }
      for (var q in s.target) {
        if (Math.abs(s.v[q] - s.target[q]) > 0.001 || Math.abs(s.vel[q]) > 0.01) moving = true;
        else { s.v[q] = s.target[q]; s.vel[q] = 0; }
      }
      apply(el, s.v);
      s.raf = moving ? requestAnimationFrame(frame) : 0;
    }
    s.raf = requestAnimationFrame(frame);
  }

  // Enter: fade in and rise a few pixels, from wherever the element is now (or from y/opacity 0 if new).
  function enter(el, opts) {
    opts = opts || {};
    var fresh = !states.has(el);
    to(el, { opacity: 1, y: 0 }, { duration: opts.duration || 0.3, bounce: 0, from: fresh || opts.restart ? { opacity: 0, y: opts.y || 6 } : null });
  }

  window.Spring = { to: to, enter: enter, reduced: function () { return mq.matches; } };
})();
