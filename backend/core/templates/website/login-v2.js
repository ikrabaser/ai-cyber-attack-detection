(() => {
    const canvas = document.getElementById("topology");
    const button = document.getElementById("scene-toggle");
    const ctx = canvas.getContext("2d");

    if (!ctx) {
        button.hidden = true;
        return;
    }

    const root = document.documentElement;
    const tr = root.lang === "tr";
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");

    let running = !reduced.matches;
    let frame = null;
    let w = 0;
    let h = 0;
    let dpr = 1;
    let lastTime = 1200;

    const nodes = [
        {x:125,y:110,title:"Zeek",sub:tr?"Ag trafigi":"Network traffic"},
        {x:125,y:200,title:tr?"Olaylar":"Events",sub:tr?"Telemetri":"Telemetry"},
        {x:125,y:290,title:"Threat Intel",sub:"CVE / KEV / EPSS"},
        {x:675,y:110,title:tr?"Tespit":"Detection",sub:"Incidents"},
        {x:675,y:200,title:tr?"Analiz":"Investigation",sub:"AI Agent"},
        {x:675,y:290,title:tr?"Mudahale":"Response",sub:"Policy / Audit"}
    ];

    function palette() {
        const dark = root.dataset.theme === "dark";

        return dark ? {
            line:"#365248",
            text:"#deebe1",
            muted:"#86a496",
            surface:"#1b3028",
            center:"#233e31",
            accent:"#abd1b4",
            particle:"#c2ddc4",
            border:"#547662"
        } : {
            line:"#afc3b4",
            text:"#274336",
            muted:"#678475",
            surface:"#f2f6f0",
            center:"#d6e4d8",
            accent:"#487d5f",
            particle:"#4e8969",
            border:"#89a995"
        };
    }

    function rounded(x,y,width,height,r) {
        ctx.beginPath();
        ctx.roundRect(x,y,width,height,r);
    }

    function text(value,x,y,size,color,align="center",weight=400) {
        ctx.font = `${weight} ${size}px "Segoe UI", sans-serif`;
        ctx.fillStyle = color;
        ctx.textAlign = align;
        ctx.fillText(value,x,y);
    }

    function bezier(a,b,c,d,t) {
        const u = 1-t;
        return u*u*u*a+3*u*u*t*b+3*u*t*t*c+t*t*t*d;
    }

    function link(a,b,time,index,p) {
        const c1 = a.x + (b.x-a.x)*.4;
        const c2 = b.x - (b.x-a.x)*.4;

        ctx.beginPath();
        ctx.moveTo(a.x,a.y);
        ctx.bezierCurveTo(c1,a.y,c2,b.y,b.x,b.y);
        ctx.strokeStyle = p.line;
        ctx.lineWidth = 1.3;
        ctx.stroke();

        // Moving packet with a short trailing path.
        const phase = (time / (2900+index*180) + index*.17) % 1;

        for (let j=0;j<12;j++) {
            const t = Math.max(0,phase-j*.009);
            const x = bezier(a.x,c1,c2,b.x,t);
            const y = bezier(a.y,a.y,b.y,b.y,t);

            ctx.globalAlpha = 1-j/12;
            ctx.beginPath();
            ctx.arc(x,y,j===0?3:1.4,0,Math.PI*2);
            ctx.fillStyle = p.particle;
            ctx.fill();
        }

        ctx.globalAlpha = 1;
    }

    function nodeCard(node,p) {
        rounded(node.x-76,node.y-29,152,58,9);
        ctx.fillStyle = p.surface;
        ctx.fill();
        ctx.strokeStyle = p.border;
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(node.x-54,node.y-5,4,0,Math.PI*2);
        ctx.fillStyle = p.accent;
        ctx.fill();

        text(node.title,node.x-42,node.y-1,13,p.text,"left",600);
        text(node.sub,node.x-42,node.y+15,10,p.muted,"left");
    }

    function render(time) {
        if (!w || !h) return;

        lastTime = time;
        const p = palette();

        ctx.setTransform(dpr,0,0,dpr,0,0);
        ctx.clearRect(0,0,w,h);

        const scale = Math.min(w/800,h/400);

        ctx.translate((w-800*scale)/2,(h-400*scale)/2);
        ctx.scale(scale,scale);

        // Three architectural zones.
        text(tr?"VERI KAYNAKLARI":"DATA SOURCES",125,42,11,p.muted,"center",600);
        text(tr?"ANALIZ MOTORU":"ANALYSIS ENGINE",400,42,11,p.muted,"center",600);
        text(tr?"OPERASYONLAR":"OPERATIONS",675,42,11,p.muted,"center",600);

        ctx.setLineDash([3,7]);
        ctx.strokeStyle = p.line;

        for (const x of [250,550]) {
            ctx.beginPath();
            ctx.moveTo(x,65);
            ctx.lineTo(x,335);
            ctx.stroke();
        }

        ctx.setLineDash([]);

        const center = {x:400,y:200};

        nodes.slice(0,3).forEach((node,i) => {
            link({x:node.x+76,y:node.y},{x:310,y:200},time,i,p);
        });

        nodes.slice(3).forEach((node,i) => {
            link({x:490,y:200},{x:node.x-76,y:node.y},time,i+3,p);
        });

        // Animated, restrained scanning ring.
        ctx.beginPath();
        ctx.arc(center.x,center.y,113,0,Math.PI*2);
        ctx.strokeStyle = p.line;
        ctx.lineWidth = 1;
        ctx.stroke();

        const phase = (time/7500)*Math.PI*2;

        ctx.beginPath();
        ctx.arc(center.x,center.y,113,phase,phase+Math.PI*.55);
        ctx.strokeStyle = p.accent;
        ctx.lineWidth = 2;
        ctx.stroke();

        rounded(308,118,184,164,16);
        ctx.fillStyle = p.center;
        ctx.fill();
        ctx.lineWidth = 1.2;
        ctx.strokeStyle = p.border;
        ctx.stroke();

        // Central processing symbol.
        const iconY = 158;

        for (let i=0;i<3;i++) {
            const side = 16+i*10;
            ctx.save();
            ctx.translate(center.x,iconY);
            ctx.rotate(Math.PI/4);
            ctx.strokeStyle = p.accent;
            ctx.globalAlpha = .85-i*.2;
            ctx.strokeRect(-side/2,-side/2,side,side);
            ctx.restore();
        }

        ctx.globalAlpha = 1;

        text("CyberGuard",400,201,19,p.text,"center",650);
        text("XGBoost / LSTM / AE",400,222,11,p.muted);

        // Processing bars.
        for (let i=0;i<16;i++) {
            const height = 4+Math.abs(
                Math.sin(time/620+i*.7)
            )*15;

            rounded(342+i*7.4,263-height,4,height,1.5);
            ctx.fillStyle = p.accent;
            ctx.fill();
        }

        nodes.forEach(node => nodeCard(node,p));

        text(
            tr?"Temsili guvenlik veri akisi":"Illustrative security data flow",
            400,365,11,p.muted
        );
    }

    function loop(time) {
        render(time);
        frame = running && !document.hidden
            ? requestAnimationFrame(loop)
            : null;
    }

    function sync() {
        if (frame !== null) cancelAnimationFrame(frame);
        frame = null;

        button.textContent = running
            ? (tr?"Duraklat":"Pause")
            : (tr?"Oynat":"Play");

        button.setAttribute("aria-pressed",String(!running));

        if (running && !document.hidden) {
            frame = requestAnimationFrame(loop);
        } else {
            render(lastTime);
        }
    }

    function resize() {
        const rect = canvas.getBoundingClientRect();
        dpr = Math.min(devicePixelRatio || 1,2);
        w = rect.width;
        h = rect.height;

        canvas.width = Math.round(w*dpr);
        canvas.height = Math.round(h*dpr);

        render(lastTime);
    }

    button.addEventListener("click", () => {
        running = !running;
        sync();
    });

    reduced.addEventListener("change", () => {
        running = !reduced.matches;
        sync();
    });

    document.addEventListener("visibilitychange", sync);

    new MutationObserver(() => render(lastTime)).observe(root,{
        attributes:true,
        attributeFilter:["data-theme"]
    });

    if ("ResizeObserver" in window) {
        new ResizeObserver(resize).observe(canvas);
    } else {
        window.addEventListener("resize", resize);
    }

    resize();
    sync();
})();