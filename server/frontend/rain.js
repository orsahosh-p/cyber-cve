"use strict";

function startRain() {
  const canvas = document.getElementById("rain");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const glyphs = "アイウエオカキクケコサシスセソタチツテトナニヌネノ0123456789ABCDEF<>{}=/";
  const size = 15;
  let drops = [];

  const resize = () => {
    const ratio = window.devicePixelRatio || 1;
    canvas.width = innerWidth * ratio;
    canvas.height = innerHeight * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    drops = Array.from({length: Math.ceil(innerWidth / size)}, () => Math.random() * -60);
  };

  const draw = () => {
    const light = document.documentElement.dataset.theme === "light";
    ctx.fillStyle = light ? "rgba(255, 255, 255, 0.09)" : "rgba(0, 0, 0, 0.09)";
    ctx.fillRect(0, 0, innerWidth, innerHeight);
    ctx.font = `${size - 2}px monospace`;

    drops.forEach((y, i) => {
      const char = glyphs[Math.floor(Math.random() * glyphs.length)];
      ctx.fillStyle = Math.random() > 0.985 ? (light ? "#000000" : "#ffffff") : (light ? "#555555" : "#8f8f8f");
      ctx.fillText(char, i * size, y * size);
      drops[i] = y * size > innerHeight && Math.random() > 0.975 ? 0 : y + 0.5;
    });
  };

  resize();
  addEventListener("resize", resize);

  if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
    for (let i = 0; i < 120; i++) draw();
    return;
  }

  let last = 0;
  const loop = (time) => {
    if (time - last > 90 && !document.hidden) {
      draw();
      last = time;
    }
    requestAnimationFrame(loop);
  };
  requestAnimationFrame(loop);
}

startRain();
