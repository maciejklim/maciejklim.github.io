"use strict";
// Shared background canvas: starfield + live network topology map.
// Routers, switches and firewalls wired into one spanning network; packets hop
// across devices and hostile (red) packets are dropped at firewalls.
window.RadarSky = (() => {
  function init(canvasId = "sky") {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const c = document.getElementById(canvasId);
    if (!c) return;
    const ctx = c.getContext("2d");
    let w, hgt, dpr, stars, nodes, adj, packets = [], drops = [], last = 0;

    const LINE = "110,231,255", AMBER = "255,181,71", RED = "255,93,93";

    function setup() {
      dpr = Math.min(devicePixelRatio || 1, 2);
      w = c.width = innerWidth * dpr;
      hgt = c.height = innerHeight * dpr;
      const area = innerWidth * innerHeight;
      stars = Array.from({ length: Math.round(area / 6000) }, () => ({
        x: Math.random() * w, y: Math.random() * hgt,
        r: Math.random() * 0.9 * dpr + 0.2, a: Math.random() * 0.35 + 0.08, t: Math.random() * 6.28,
      }));
      const want = Math.max(12, Math.round(area / 36000)), gap = 105 * dpr;
      nodes = [];
      for (let tries = 0; nodes.length < want && tries < want * 60; tries++) {
        const x = 30 * dpr + Math.random() * (w - 60 * dpr), y = 30 * dpr + Math.random() * (hgt - 60 * dpr);
        if (nodes.every((n) => Math.hypot(n.x - x, n.y - y) > gap)) nodes.push({ x, y, hit: -1e9 });
      }
      for (const n of nodes) {
        const r = Math.random();
        n.type = r < 0.16 ? "fw" : r < 0.46 ? "router" : "switch";
      }
      adj = nodes.map(() => new Set());
      const link = (a, b) => { adj[a].add(b); adj[b].add(a); };
      const inTree = new Set([0]);
      while (inTree.size < nodes.length) {
        let best = null;
        for (const a of inTree) for (let b = 0; b < nodes.length; b++) {
          if (inTree.has(b)) continue;
          const d = Math.hypot(nodes[a].x - nodes[b].x, nodes[a].y - nodes[b].y);
          if (!best || d < best[2]) best = [a, b, d];
        }
        link(best[0], best[1]); inTree.add(best[1]);
      }
      nodes.forEach((n, a) => {
        if (adj[a].size >= 3 || Math.random() < 0.5) return;
        const near = nodes.map((m, b) => [b, Math.hypot(m.x - n.x, m.y - n.y)])
          .filter(([b, d]) => b !== a && !adj[a].has(b) && d < 220 * dpr).sort((p, q) => p[1] - q[1]);
        if (near[0]) link(a, near[0][0]);
      });
      packets = []; drops = [];
    }

    function arrow(x1, y1, x2, y2, s) {
      const ang = Math.atan2(y2 - y1, x2 - x1), hd = s * 0.38;
      ctx.moveTo(x1, y1); ctx.lineTo(x2, y2);
      ctx.moveTo(x2, y2); ctx.lineTo(x2 - hd * Math.cos(ang - 0.6), y2 - hd * Math.sin(ang - 0.6));
      ctx.moveTo(x2, y2); ctx.lineTo(x2 - hd * Math.cos(ang + 0.6), y2 - hd * Math.sin(ang + 0.6));
    }

    function device(n, now) {
      const s = 8 * dpr, glow = Math.max(0, 1 - (now - n.hit) / 700);
      const col = n.type === "fw" ? "255,140,110" : LINE;
      const alpha = 0.3 + 0.55 * glow;
      if (glow > 0) {
        ctx.fillStyle = `rgba(${col},${0.12 * glow})`;
        ctx.beginPath(); ctx.arc(n.x, n.y, s * 2.4, 0, 6.28); ctx.fill();
      }
      ctx.fillStyle = "rgba(8,12,24,0.92)";
      ctx.strokeStyle = `rgba(${col},${alpha})`;
      ctx.lineWidth = dpr;
      ctx.beginPath();
      if (n.type === "router") {
        ctx.arc(n.x, n.y, s, 0, 6.28); ctx.fill(); ctx.stroke();
        ctx.beginPath();
        const k = s * 0.32, e = s * 0.78;
        arrow(n.x, n.y - k, n.x, n.y - e, s); arrow(n.x, n.y + k, n.x, n.y + e, s);
        arrow(n.x - e, n.y, n.x - k, n.y, s); arrow(n.x + e, n.y, n.x + k, n.y, s);
        ctx.stroke();
      } else if (n.type === "switch") {
        const bw = s * 2.3, bh = s * 1.3;
        ctx.roundRect(n.x - bw / 2, n.y - bh / 2, bw, bh, 2 * dpr); ctx.fill(); ctx.stroke();
        ctx.beginPath();
        arrow(n.x - bw * 0.3, n.y - bh * 0.2, n.x + bw * 0.3, n.y - bh * 0.2, s * 0.9);
        arrow(n.x + bw * 0.3, n.y + bh * 0.2, n.x - bw * 0.3, n.y + bh * 0.2, s * 0.9);
        ctx.stroke();
      } else {
        const bw = s * 2.1, bh = s * 1.6, x0 = n.x - bw / 2, y0 = n.y - bh / 2;
        ctx.rect(x0, y0, bw, bh); ctx.fill(); ctx.stroke();
        ctx.beginPath();
        for (let r = 1; r < 3; r++) { ctx.moveTo(x0, y0 + (bh * r) / 3); ctx.lineTo(x0 + bw, y0 + (bh * r) / 3); }
        for (let r = 0; r < 3; r++) {
          const off = r % 2 ? bw / 4 : bw / 2;
          for (let x = x0 + off; x < x0 + bw - 1; x += bw / 2) { ctx.moveTo(x, y0 + (bh * r) / 3); ctx.lineTo(x, y0 + (bh * (r + 1)) / 3); }
        }
        ctx.stroke();
      }
    }

    function spawn() {
      const start = (Math.random() * nodes.length) | 0;
      const path = [start];
      const hops = 2 + ((Math.random() * 5) | 0);
      for (let k = 0; k < hops; k++) {
        const cur = path[path.length - 1], prev = path[path.length - 2];
        const next = [...adj[cur]].filter((b) => b !== prev);
        if (!next.length) break;
        path.push(next[(Math.random() * next.length) | 0]);
      }
      if (path.length < 2) return;
      packets.push({ path, leg: 0, p: 0, bad: Math.random() < 0.18 });
      nodes[start].hit = performance.now();
    }

    function frame(now) {
      const dt = Math.min(64, now - (last || now)); last = now;
      ctx.clearRect(0, 0, w, hgt);
      for (const st of stars) {
        ctx.fillStyle = `rgba(220,230,255,${st.a * (0.75 + 0.25 * Math.sin(now / 1400 + st.t))})`;
        ctx.fillRect(st.x, st.y, st.r, st.r);
      }
      ctx.lineWidth = dpr * 0.7;
      ctx.strokeStyle = `rgba(${LINE},0.11)`;
      ctx.beginPath();
      adj.forEach((set, a) => set.forEach((b) => {
        if (b < a) return;
        ctx.moveTo(nodes[a].x, nodes[a].y); ctx.lineTo(nodes[b].x, nodes[b].y);
      }));
      ctx.stroke();

      if (Math.random() < 0.025 && packets.length < 7) spawn();
      const speed = 0.085 * dpr * dt;
      packets = packets.filter((pk) => {
        const a = nodes[pk.path[pk.leg]], b = nodes[pk.path[pk.leg + 1]];
        pk.p += speed / Math.max(1, Math.hypot(b.x - a.x, b.y - a.y));
        if (pk.p < 1) return true;
        b.hit = now;
        if (pk.bad && b.type === "fw") { drops.push({ x: b.x, y: b.y, t: now }); return false; }
        pk.leg++; pk.p = 0;
        return pk.leg < pk.path.length - 1;
      });
      for (const pk of packets) {
        const a = nodes[pk.path[pk.leg]], b = nodes[pk.path[pk.leg + 1]];
        const x = a.x + (b.x - a.x) * pk.p, y = a.y + (b.y - a.y) * pk.p;
        const len = Math.hypot(b.x - a.x, b.y - a.y) || 1, tail = Math.min(pk.p * len, 22 * dpr);
        const tx = x - ((b.x - a.x) / len) * tail, ty = y - ((b.y - a.y) / len) * tail;
        const col = pk.bad ? RED : AMBER;
        const g = ctx.createLinearGradient(tx, ty, x, y);
        g.addColorStop(0, `rgba(${col},0)`); g.addColorStop(1, `rgba(${col},0.7)`);
        ctx.strokeStyle = g; ctx.lineWidth = 1.6 * dpr;
        ctx.beginPath(); ctx.moveTo(tx, ty); ctx.lineTo(x, y); ctx.stroke();
        ctx.fillStyle = `rgba(${col},0.95)`;
        const q = 2.2 * dpr;
        ctx.fillRect(x - q, y - q, q * 2, q * 2);
      }
      for (const n of nodes) device(n, now);
      drops = drops.filter((d) => now - d.t < 900);
      for (const d of drops) {
        const k = (now - d.t) / 900;
        ctx.strokeStyle = `rgba(${RED},${0.6 * (1 - k)})`; ctx.lineWidth = 1.4 * dpr;
        ctx.beginPath(); ctx.arc(d.x, d.y, (12 + 16 * k) * dpr, 0, 6.28); ctx.stroke();
      }
      if (!document.hidden) requestAnimationFrame(frame);
    }

    setup();
    addEventListener("resize", setup);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) { last = 0; requestAnimationFrame(frame); } });
    requestAnimationFrame(frame);
  }

  return { init };
})();
