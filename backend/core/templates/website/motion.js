(() => {
    const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");

    if (reducedMotion.matches) return;

    if ("IntersectionObserver" in window) {
        const revealElements = document.querySelectorAll(
            ".technology, .section-heading, .feature, " +
            ".architecture h2, .pipeline, footer"
        );

        const revealObserver = new IntersectionObserver(
            entries => {
                for (const entry of entries) {
                    if (entry.isIntersecting) {
                        entry.target.classList.add("is-visible");
                        revealObserver.unobserve(entry.target);
                    }
                }
            },
            { threshold: 0.08 }
        );

        revealElements.forEach(element => {
            element.classList.add("reveal-item");
            revealObserver.observe(element);
        });

        document.body.classList.add("motion-ready");

        const activityObserver = new IntersectionObserver(
            entries => {
                for (const entry of entries) {
                    entry.target.classList.toggle(
                        "motion-visible",
                        entry.isIntersecting
                    );
                }
            },
            { threshold: 0.05 }
        );

        document.querySelectorAll(".feature, .pipeline").forEach(element => {
            activityObserver.observe(element);
        });
    }

    // Animate illustrative metrics, not live SOC data.
    const counters = document.querySelectorAll(".metrics strong");

    counters.forEach((element, index) => {
        const original = element.textContent.trim();
        const target = Number(original);

        if (!Number.isFinite(target)) return;

        const start = performance.now() + index * 100;
        const duration = 950;

        function update(now) {
            if (reducedMotion.matches) {
                element.textContent = original;
                return;
            }

            const progress = Math.min(
                1,
                Math.max(0, (now-start)/duration)
            );

            const eased = 1 - Math.pow(1-progress, 3);

            element.textContent = String(
                Math.round(target * eased)
            ).padStart(original.length, "0");

            if (progress < 1) {
                requestAnimationFrame(update);
            } else {
                element.textContent = original;
            }
        }

        requestAnimationFrame(update);
    });
})();