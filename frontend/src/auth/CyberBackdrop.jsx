import { useEffect, useRef } from "react";

const GLYPHS = ["SOC", "IOC", "AI", "0xF4", "TLS", "RBAC", "EDR", "SIEM"];

export function CyberBackdrop({ portal = "client" }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    let frameId = 0;
    const isOwner = portal === "owner";
    const primaryRgb = isOwner ? "245, 158, 11" : "56, 189, 248";
    const secondaryRgb = isOwner ? "251, 191, 36" : "34, 211, 238";

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    resize();
    window.addEventListener("resize", resize);

    const nodeCount = 46;
    const nodes = Array.from({ length: nodeCount }, (_, idx) => ({
      x: Math.random() * canvas.width,
      y: Math.random() * canvas.height,
      vx: (Math.random() - 0.5) * 0.45,
      vy: (Math.random() - 0.5) * 0.45,
      r: 1.8 + Math.random() * 2.2,
      pulse: Math.random() * Math.PI * 2,
      glyph: idx % 7 === 0 ? GLYPHS[idx % GLYPHS.length] : null,
    }));

    let sweepAngle = 0;

    const render = () => {
      const { width, height } = canvas;
      ctx.clearRect(0, 0, width, height);

      // Center radar pulse rings behind the login card
      const cx = width / 2;
      const cy = height / 2;
      const maxRadius = Math.min(width, height) * 0.44;
      for (let i = 1; i <= 4; i++) {
        ctx.beginPath();
        ctx.arc(cx, cy, (maxRadius / 4) * i, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${primaryRgb}, ${0.14 - i * 0.025})`;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Rotating scanner beam
      sweepAngle = (sweepAngle + 0.006) % (Math.PI * 2);
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, maxRadius, sweepAngle, sweepAngle + 0.35);
      ctx.closePath();
      const grad = ctx.createRadialGradient(cx, cy, 10, cx, cy, maxRadius);
      grad.addColorStop(0, `rgba(${primaryRgb}, 0.14)`);
      grad.addColorStop(1, `rgba(${primaryRgb}, 0)`);
      ctx.fillStyle = grad;
      ctx.fill();

      // Update nodes & draw neural defense connections
      for (const node of nodes) {
        node.x += node.vx;
        node.y += node.vy;
        node.pulse += 0.03;
        if (node.x < 0 || node.x > width) node.vx *= -1;
        if (node.y < 0 || node.y > height) node.vy *= -1;
      }

      const linkDist = 165;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = nodes[i].x - nodes[j].x;
          const dy = nodes[i].y - nodes[j].y;
          const dist = Math.hypot(dx, dy);
          if (dist < linkDist) {
            const alpha = (1 - dist / linkDist) * 0.28;
            ctx.beginPath();
            ctx.moveTo(nodes[i].x, nodes[i].y);
            ctx.lineTo(nodes[j].x, nodes[j].y);
            ctx.strokeStyle = `rgba(${primaryRgb}, ${alpha})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
      }

      for (const node of nodes) {
        const glow = 0.45 + 0.45 * Math.sin(node.pulse);
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${secondaryRgb}, ${glow})`;
        ctx.fill();

        if (node.glyph) {
          ctx.font = "600 10px monospace";
          ctx.fillStyle = `rgba(${secondaryRgb}, 0.38)`;
          ctx.fillText(node.glyph, node.x + 8, node.y + 3);
        }
      }

      frameId = window.requestAnimationFrame(render);
    };

    frameId = window.requestAnimationFrame(render);
    return () => {
      window.cancelAnimationFrame(frameId);
      window.removeEventListener("resize", resize);
    };
  }, [portal]);

  return (
    <div className="cyber-backdrop" aria-hidden="true">
      <div className={`cyber-grid ${portal === "owner" ? "cyber-grid-owner" : ""}`} />
      <div className={`cyber-glow ${portal === "owner" ? "cyber-glow-owner" : ""}`} />
      <canvas ref={canvasRef} className="cyber-canvas" />
      <div className="cyber-hud-tl">NEURAL DEFENSE MESH · ONLINE</div>
      <div className="cyber-hud-br">
        {portal === "owner" ? "GOVERNANCE CORE · OWNER ENCLAVE" : "ZERO-TRUST GATEWAY · TLS VERIFIED"}
      </div>
    </div>
  );
}
