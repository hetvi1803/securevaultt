/**
 * SecureVault Animated Background
 * Renders subtle glowing white dots on a fixed canvas that drift organically
 * and move interactively with the user's cursor.
 */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", () => {
    const canvas = document.getElementById("svParticleBg");
    if (!canvas) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const mouse = {
      x: width / 2,
      y: height / 2,
      prevX: width / 2,
      prevY: height / 2,
      vx: 0,
      vy: 0,
      active: false,
    };

    const dots = [];

    function targetDotCount() {
      const area = width * height;
      return Math.max(45, Math.min(115, Math.floor(area / 16000)));
    }

    function createDot() {
      const depth = 0.35 + Math.random() * 0.65;
      return {
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.35 * depth,
        vy: (Math.random() - 0.5) * 0.35 * depth,
        radius: 1.0 + Math.random() * 1.7,
        alpha: 0.25 + Math.random() * 0.5,
        depth,
      };
    }

    function resize() {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const desired = targetDotCount();
      while (dots.length < desired) dots.push(createDot());
      if (dots.length > desired) dots.length = desired;
    }

    window.addEventListener("resize", resize);

    window.addEventListener(
      "mousemove",
      (e) => {
        mouse.vx = e.clientX - mouse.x;
        mouse.vy = e.clientY - mouse.y;
        mouse.prevX = mouse.x;
        mouse.prevY = mouse.y;
        mouse.x = e.clientX;
        mouse.y = e.clientY;
        mouse.active = true;
      },
      { passive: true }
    );

    window.addEventListener("mouseleave", () => {
      mouse.active = false;
      mouse.vx = 0;
      mouse.vy = 0;
    });

    function drawStatic() {
      ctx.clearRect(0, 0, width, height);
      for (const dot of dots) {
        ctx.beginPath();
        ctx.arc(dot.x, dot.y, dot.radius, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(255, 255, 255, ${dot.alpha})`;
        ctx.fill();
      }
    }

    function animate() {
      ctx.clearRect(0, 0, width, height);

      // Decay cursor velocity smoothly each frame
      mouse.vx *= 0.86;
      mouse.vy *= 0.86;

      const interactRadius = 180;

      for (let i = 0; i < dots.length; i++) {
        const dot = dots[i];

        // Gentle organic ambient drift
        dot.x += dot.vx;
        dot.y += dot.vy;

        // Interactive cursor movement: dots near cursor follow & glide with cursor
        if (mouse.active) {
          const dx = mouse.x - dot.x;
          const dy = mouse.y - dot.y;
          const dist = Math.hypot(dx, dy);

          // Subtle global parallax shift tied to cursor velocity
          dot.x += mouse.vx * 0.045 * dot.depth;
          dot.y += mouse.vy * 0.045 * dot.depth;

          if (dist < interactRadius && dist > 1) {
            const influence = 1 - dist / interactRadius;
            // Soft attraction toward cursor + momentum carry
            dot.x += (dx / dist) * influence * 0.65 + mouse.vx * influence * 0.14;
            dot.y += (dy / dist) * influence * 0.65 + mouse.vy * influence * 0.14;
          }
        }

        // Wrap around viewport edges seamlessly
        if (dot.x < -10) dot.x = width + 10;
        if (dot.x > width + 10) dot.x = -10;
        if (dot.y < -10) dot.y = height + 10;
        if (dot.y > height + 10) dot.y = -10;

        // Draw glowing white dot
        ctx.beginPath();
        ctx.arc(dot.x, dot.y, dot.radius, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(255, 255, 255, ${dot.alpha})`;
        ctx.fill();

        // Subtle white connections for dots close to the cursor
        if (mouse.active) {
          const distToMouse = Math.hypot(mouse.x - dot.x, mouse.y - dot.y);
          if (distToMouse < 130) {
            for (let j = i + 1; j < dots.length; j++) {
              const other = dots[j];
              const d2 = Math.hypot(dot.x - other.x, dot.y - other.y);
              if (d2 < 95) {
                const lineAlpha = (1 - d2 / 95) * (1 - distToMouse / 130) * 0.22;
                ctx.beginPath();
                ctx.moveTo(dot.x, dot.y);
                ctx.lineTo(other.x, other.y);
                ctx.strokeStyle = `rgba(255, 255, 255, ${lineAlpha.toFixed(3)})`;
                ctx.lineWidth = 0.8;
                ctx.stroke();
              }
            }
          }
        }
      }

      window.requestAnimationFrame(animate);
    }

    resize();
    if (prefersReducedMotion) {
      drawStatic();
    } else {
      window.requestAnimationFrame(animate);
    }
  });
})();
