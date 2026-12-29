(() => {
  'use strict';

  const canvas = document.querySelector('.dot-trails');
  if (!canvas) return;
  const context = canvas.getContext('2d');
  if (!context) return;

  const styles = getComputedStyle(document.documentElement);
  const pitch = parseFloat(styles.getPropertyValue('--dot-pitch')) || 6;
  const radius = parseFloat(styles.getPropertyValue('--dot-radius')) || 0.55;
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  const length = 24;
  const frameInterval = 1000 / 12;
  let width = 0;
  let height = 0;
  let frame = 0;
  let lastPaint = 0;
  let dirty = true;
  let trails = [];
  let bounds;

  const random = (min, max) => Math.floor(min + Math.random() * (max - min + 1));
  const updateBounds = () => {
    bounds = {
      left: Math.ceil((scrollX - pitch / 2) / pitch),
      top: Math.ceil((scrollY - pitch / 2) / pitch),
      right: Math.floor((scrollX + width - pitch / 2) / pitch),
      bottom: Math.floor((scrollY + height - pitch / 2) / pitch)
    };
  };
  const inside = cell => cell.x >= bounds.left && cell.x <= bounds.right && cell.y >= bounds.top && cell.y <= bounds.bottom;

  const advance = trail => {
    const [dx, dy] = trail.direction;
    const turns = [[-dy, dx], [dy, -dx]];
    if (Math.random() < 0.5) turns.reverse();
    const directions = trail.untilTurn <= 0 ? [...turns, trail.direction] : [trail.direction, ...turns];
    const head = trail.cells[0];
    const direction = directions.find(([x, y]) => {
      const next = { x: head.x + x, y: head.y + y };
      return inside(next) && !trail.cells.slice(0, -1).some(cell => cell.x === next.x && cell.y === next.y);
    });
    if (!direction) return false;
    if (direction[0] !== dx || direction[1] !== dy) trail.untilTurn = random(5, 14);
    trail.untilTurn--;
    trail.direction = direction;
    trail.cells.unshift({ x: head.x + direction[0], y: head.y + direction[1] });
    trail.cells.length = Math.min(trail.cells.length, length);
    return true;
  };

  const createTrail = (index, now) => {
    let x = random(bounds.left, bounds.right);
    const shell = document.querySelector('.desktop');
    const margin = shell ? Math.floor(shell.getBoundingClientRect().left / pitch) : 0;
    // Start the desktop trails in the exposed margins; the panels mask them naturally.
    if (margin > 5 && index % 4 !== 3) {
      x = index % 2 === 0 ? random(bounds.left + 1, bounds.left + margin - 2) : random(bounds.right - margin + 2, bounds.right - 1);
    }
    const trail = {
      cells: [{ x, y: random(bounds.top, bounds.bottom) }],
      direction: Math.random() < 0.5 ? [0, 1] : [0, -1],
      untilTurn: random(5, 14),
      born: now,
      nextStep: now + random(140, 210)
    };
    for (let step = 0; step < length; step++) if (!advance(trail)) break;
    return trail;
  };

  const resize = () => {
    width = innerWidth;
    height = innerHeight;
    const scale = devicePixelRatio || 1;
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    context.setTransform(scale, 0, 0, scale, 0, 0);
    updateBounds();
    const now = performance.now();
    const count = Math.min(36, Math.max(8, Math.round(width * height / 40000)));
    trails = Array.from({ length: count }, (_, index) => createTrail(index, now));
    dirty = true;
  };

  const paint = now => {
    context.clearRect(0, 0, width, height);
    context.fillStyle = '#6c884f';
    const dots = new Map();
    trails.forEach(trail => {
      const arrival = Math.min((now - trail.born) / 1800, 1);
      trail.cells.forEach((cell, index) => {
        if (!inside(cell)) return;
        const alpha = 0.5 * arrival * Math.pow(1 - index / length, 1.6);
        const key = `${cell.x},${cell.y}`;
        // Crossing trails share one tint instead of accumulating brightness.
        if (!dots.has(key) || dots.get(key).alpha < alpha) dots.set(key, { cell, alpha });
      });
    });
    dots.forEach(({ cell, alpha }) => {
      // Match the original dot radius, centers, and document scroll phase.
      context.globalAlpha = alpha;
      context.beginPath();
      context.arc(cell.x * pitch + pitch / 2 - scrollX, cell.y * pitch + pitch / 2 - scrollY, radius, 0, Math.PI * 2);
      context.fill();
    });
    context.globalAlpha = 1;
  };

  const tick = now => {
    if (dirty || now - lastPaint >= frameInterval) {
      updateBounds();
      trails = trails.map((trail, index) => {
        if (!inside(trail.cells[0])) return createTrail(index, now);
        if (now >= trail.nextStep) {
          if (!advance(trail)) return createTrail(index, now);
          trail.nextStep = now + random(140, 210);
        }
        return trail;
      });
      paint(now);
      lastPaint = now;
      dirty = false;
    }
    frame = requestAnimationFrame(tick);
  };

  const stop = () => {
    cancelAnimationFrame(frame);
    frame = 0;
    context.clearRect(0, 0, width, height);
  };
  const sync = () => {
    if (reducedMotion.matches || document.hidden) {
      stop();
    } else if (!frame) {
      resize();
      lastPaint = 0;
      frame = requestAnimationFrame(tick);
    }
  };

  addEventListener('resize', () => { if (frame) resize(); }, { passive: true });
  addEventListener('scroll', () => { dirty = true; }, { passive: true });
  reducedMotion.addEventListener('change', sync);
  document.addEventListener('visibilitychange', sync);
  sync();
})();
