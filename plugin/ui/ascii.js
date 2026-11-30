(() => {
    const RAMP = " .:-=+*#%@";
    const CELL_WIDTH = 8;
    const CELL_HEIGHT = 11;
    const FRAME = 70;
    const REVEAL = 900;

    function clamp(value) {
        return Math.min(1, Math.max(0, value));
    }

    function intensity(x, y, angle, time) {
        const radius = Math.hypot(x, y * 0.55);
        const rays = 0.5 + 0.5 * Math.sin(angle * 17 + Math.sin(radius * 6 - time) * 1.3 + time * 0.6);
        const rings = 0.5 + 0.5 * Math.sin(radius * 13 - time * 3.1);
        const fade = clamp((radius - 0.3) * 3.2) * clamp((1.08 - radius) * 2.2);
        return Math.pow(rays * 0.7 + rings * 0.3, 2.4) * fade;
    }

    function attach(canvas) {
        const context = canvas.getContext("2d");
        const still = window.matchMedia("(prefers-reduced-motion: reduce)");
        let timer = null;
        let time = 2.4;
        const introStart = performance.now();
        let onScreen = true;
        let width = 0;
        let height = 0;
        let shown = 0;

        function busy() {
            return canvas.dataset.busy === "true";
        }

        function draw(reveal) {
            shown = reveal;
            context.clearRect(0, 0, width, height);
            const columns = Math.ceil(width / CELL_WIDTH);
            const rows = Math.ceil(height / CELL_HEIGHT);
            const offsetX = (width - columns * CELL_WIDTH) / 2;
            const offsetY = (height - rows * CELL_HEIGHT) / 2;
            const hot = busy() ? 0.38 : 0.6;
            const reach = Math.min(width / 2, height * 3.6);
            for (let row = 0; row < rows; row++) {
                const top = offsetY + (row + 0.5) * CELL_HEIGHT - height / 2;
                const y = top / (height / 2);
                for (let column = 0; column < columns; column++) {
                    const left = offsetX + (column + 0.5) * CELL_WIDTH - width / 2;
                    const x = left / reach;
                    if (Math.hypot(x, y * 0.55) > reveal * 1.2) continue;
                    const value = intensity(x, y, Math.atan2(top * 3, left), time);
                    const glyph = RAMP[Math.min(RAMP.length - 1, Math.floor(value * RAMP.length))];
                    if (glyph === " ") continue;
                    context.fillStyle = value > hot
                        ? "#ff4d1c"
                        : `rgba(170, 174, 187, ${(0.1 + value * 0.65).toFixed(2)})`;
                    context.fillText(glyph, offsetX + column * CELL_WIDTH, offsetY + row * CELL_HEIGHT);
                }
            }
        }

        function resize() {
            const ratio = window.devicePixelRatio || 1;
            width = canvas.clientWidth;
            height = canvas.clientHeight;
            canvas.width = Math.round(width * ratio);
            canvas.height = Math.round(height * ratio);
            context.setTransform(ratio, 0, 0, ratio, 0, 0);
            context.font = "10px 'Polkey Mono', ui-monospace, monospace";
            context.textBaseline = "top";
            draw(shown);
        }

        function tick() {
            timer = null;
            if (document.hidden || !onScreen) return;
            const reveal = Math.min(1, (performance.now() - introStart) / REVEAL);
            if (still.matches) {
                draw(1);
                return;
            }
            time += busy() ? 0.11 : 0.05;
            draw(reveal);
            timer = setTimeout(tick, FRAME);
        }

        function wake() {
            if (timer === null) timer = setTimeout(tick, 0);
        }

        new MutationObserver(wake).observe(canvas, { attributes: true, attributeFilter: ["data-busy"] });
        new ResizeObserver(resize).observe(canvas);
        document.addEventListener("visibilitychange", () => { if (!document.hidden) wake(); });
        still.addEventListener("change", wake);
        new IntersectionObserver((entries) => {
            onScreen = entries[entries.length - 1].isIntersecting;
            if (onScreen) wake();
        }).observe(canvas);
        resize();
        if (document.fonts) document.fonts.ready.then(resize);
        wake();
    }

    for (const canvas of document.querySelectorAll("canvas[data-ascii]")) attach(canvas);
})();
