const canvas = document.getElementById('film-canvas');
const ctx = canvas.getContext('2d');
const playBtn = document.getElementById('play-btn');
const replayBtn = document.getElementById('replay-btn');
const exportBtn = document.getElementById('export-btn');
const scrubber = document.getElementById('film-scrubber');
const timeReadout = document.getElementById('time-readout');

const W = 2080;
const H = 720;
const DURATION = 30.0;

let currentTime = 0;
let playing = true;
let lastFrameTs = performance.now();

const clamp01 = (v) => Math.max(0, Math.min(1, v));
const easeOutExpo = (t) => (t >= 1 ? 1 : 1 - Math.pow(2, -10 * t));
const range = (t, start, end) => clamp01((t - start) / (end - start));

function roundRect(x, y, w, h, r) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
}

function drawShield(cx, cy, size, alpha, strokeColor = '#fafafa') {
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.translate(cx, cy);
  const s = size / 24;
  ctx.scale(s, s);
  ctx.translate(-12, -12);
  ctx.strokeStyle = strokeColor;
  ctx.lineWidth = 1.6;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  ctx.beginPath();
  ctx.moveTo(12, 2);
  ctx.lineTo(4, 5);
  ctx.lineTo(4, 11.09);
  ctx.bezierCurveTo(4, 16.14, 7.41, 20.85, 12, 22);
  ctx.bezierCurveTo(16.59, 20.85, 20, 16.14, 20, 11.09);
  ctx.lineTo(20, 5);
  ctx.closePath();
  ctx.stroke();

  ctx.beginPath();
  ctx.moveTo(9, 12);
  ctx.lineTo(11, 14);
  ctx.lineTo(15, 10);
  ctx.stroke();
  ctx.restore();
}

function renderFrame(t) {
  // Deep studio backdrop
  ctx.fillStyle = '#050507';
  ctx.fillRect(0, 0, W, H);

  const glow = ctx.createRadialGradient(W * 0.5, H * 0.35, 40, W * 0.5, H * 0.4, 900);
  glow.addColorStop(0, 'rgba(255, 255, 255, 0.055)');
  glow.addColorStop(1, 'rgba(5, 5, 7, 0)');
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, W, H);

  // Subtle 26:9 framing hairlines
  ctx.strokeStyle = 'rgba(255,255,255,0.04)';
  ctx.lineWidth = 1;
  ctx.strokeRect(36, 28, W - 72, H - 56);

  // SCENE 1 (0.0s - 4.5s): Apple-style two-beat hook
  if (t < 4.8) {
    const fadeOut = 1 - range(t, 4.0, 4.8);
    const a1 = easeOutExpo(range(t, 0.2, 1.1)) * fadeOut;
    const a2 = easeOutExpo(range(t, 1.7, 2.5)) * fadeOut;

    ctx.textAlign = 'center';
    ctx.fillStyle = `rgba(250, 250, 250, ${a1})`;
    ctx.font = '600 72px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('Your AI agents are shipping.', W / 2, H / 2 - 22 + (1 - a1) * 18);

    ctx.fillStyle = `rgba(161, 161, 170, ${a2})`;
    ctx.font = '500 44px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('So are your secrets.', W / 2, H / 2 + 48 + (1 - a2) * 18);
  }

  // SCENE 2 (4.5s - 10.2s): The Exposure (Secret + SSRF + Injection)
  if (t >= 4.4 && t < 10.5) {
    const enter = easeOutExpo(range(t, 4.5, 5.4));
    const exit = 1 - range(t, 9.7, 10.5);
    const alpha = enter * exit;

    ctx.save();
    ctx.globalAlpha = alpha;
    const cardW = 1480;
    const cardH = 380;
    const cx = (W - cardW) / 2;
    const cy = (H - cardH) / 2 + (1 - enter) * 28;

    ctx.fillStyle = '#111114';
    ctx.strokeStyle = '#27272a';
    ctx.lineWidth = 1.5;
    roundRect(cx, cy, cardW, cardH, 16);
    ctx.fill();
    ctx.stroke();

    ctx.textAlign = 'left';
    ctx.fillStyle = '#71717a';
    ctx.font = '600 20px ui-monospace, Menlo, monospace';
    ctx.fillText('UNPROTECTED AGENT PAYLOAD', cx + 44, cy + 56);

    const lines = [
      { label: 'SECRET', text: 'aws_key = "AKIAIOSFODNN7EXAMPLE"', color: '#f87171', delay: 5.2 },
      { label: 'PII', text: 'customer_pan = "ABCDE1234F"', color: '#fbbf24', delay: 6.0 },
      { label: 'SSRF', text: 'http_fetch("http://169.254.169.254/latest/meta-data/")', color: '#f87171', delay: 6.8 },
    ];

    lines.forEach((line, idx) => {
      const la = easeOutExpo(range(t, line.delay, line.delay + 0.6));
      const ly = cy + 132 + idx * 78;
      ctx.globalAlpha = alpha * la;
      ctx.fillStyle = 'rgba(239, 68, 68, 0.12)';
      roundRect(cx + 44, ly - 32, 120, 42, 8);
      ctx.fill();

      ctx.fillStyle = line.color;
      ctx.font = '700 18px ui-monospace, Menlo, monospace';
      ctx.fillText(line.label, cx + 66, ly - 5);

      ctx.fillStyle = '#fafafa';
      ctx.font = '500 28px ui-monospace, Menlo, monospace';
      ctx.fillText(line.text, cx + 190, ly - 2);
    });

    ctx.restore();
  }

  // SCENE 3 (10.2s - 17.0s): Meet CiphraGate (3-Layer Real-Time Firewall)
  if (t >= 10.0 && t < 17.4) {
    const enter = easeOutExpo(range(t, 10.2, 11.0));
    const exit = 1 - range(t, 16.5, 17.4);
    const alpha = enter * exit;

    ctx.save();
    ctx.globalAlpha = alpha;
    drawShield(W / 2, 160, 76, alpha, '#fafafa');

    ctx.textAlign = 'center';
    ctx.fillStyle = '#fafafa';
    ctx.font = '600 54px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('Meet CiphraGate.', W / 2, 248);

    const gates = [
      { title: 'DLP Redaction', sub: '[REDACTED:AWS_ACCESS_KEY:1]', badge: 'REDACT', color: '#fbbf24', start: 11.2 },
      { title: 'DNS + Redirect SSRF Guard', sub: 'Blocked 169.254.169.254 & 3xx hops', badge: '403 BLOCK', color: '#f87171', start: 12.4 },
      { title: 'Prompt Injection Firewall', sub: 'Zero-width & override scoring', badge: 'ENFORCED', color: '#34d399', start: 13.6 },
    ];

    const colW = 540;
    const gap = 36;
    const totalW = colW * 3 + gap * 2;
    const startX = (W - totalW) / 2;

    gates.forEach((g, i) => {
      const ga = easeOutExpo(range(t, g.start, g.start + 0.7));
      const gx = startX + i * (colW + gap);
      const gy = 330 + (1 - ga) * 24;
      ctx.globalAlpha = alpha * ga;

      ctx.fillStyle = '#111114';
      ctx.strokeStyle = '#27272a';
      ctx.lineWidth = 1.5;
      roundRect(gx, gy, colW, 230, 14);
      ctx.fill();
      ctx.stroke();

      ctx.textAlign = 'left';
      ctx.fillStyle = g.color;
      ctx.font = '700 17px ui-monospace, Menlo, monospace';
      ctx.fillText(g.badge, gx + 32, gy + 52);

      ctx.fillStyle = '#fafafa';
      ctx.font = '600 30px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
      ctx.fillText(g.title, gx + 32, gy + 112);

      ctx.fillStyle = '#a1a1aa';
      ctx.font = '400 21px ui-monospace, Menlo, monospace';
      ctx.fillText(g.sub, gx + 32, gy + 166);
    });

    ctx.restore();
  }

  // SCENE 4 (17.0s - 23.0s): Cryptographic Audit Chain
  if (t >= 16.9 && t < 23.3) {
    const enter = easeOutExpo(range(t, 17.0, 17.8));
    const exit = 1 - range(t, 22.5, 23.3);
    const alpha = enter * exit;

    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.textAlign = 'center';
    ctx.fillStyle = '#fafafa';
    ctx.font = '600 50px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('Every decision. Cryptographically chained.', W / 2, 185);

    const nodes = ['GENESIS', '8f3a...c104', 'c91e...7b22', 'HMAC CHECKPOINT'];
    const nodeW = 340;
    const nGap = 90;
    const totalNW = nodes.length * nodeW + (nodes.length - 1) * nGap;
    const nx0 = (W - totalNW) / 2;

    nodes.forEach((label, i) => {
      const na = easeOutExpo(range(t, 17.7 + i * 0.7, 18.4 + i * 0.7));
      const nx = nx0 + i * (nodeW + nGap);
      const ny = 310;
      ctx.globalAlpha = alpha * na;

      ctx.fillStyle = i === 3 ? 'rgba(16, 185, 129, 0.1)' : '#111114';
      ctx.strokeStyle = i === 3 ? '#10b981' : '#3f3f46';
      ctx.lineWidth = 2;
      roundRect(nx, ny, nodeW, 110, 12);
      ctx.fill();
      ctx.stroke();

      ctx.textAlign = 'center';
      ctx.fillStyle = i === 3 ? '#34d399' : '#fafafa';
      ctx.font = '600 24px ui-monospace, Menlo, monospace';
      ctx.fillText(label, nx + nodeW / 2, ny + 64);

      if (i < nodes.length - 1) {
        const lineP = easeOutExpo(range(t, 18.1 + i * 0.7, 18.6 + i * 0.7));
        ctx.strokeStyle = '#10b981';
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.moveTo(nx + nodeW, ny + 55);
        ctx.lineTo(nx + nodeW + nGap * lineP, ny + 55);
        ctx.stroke();
      }
    });

    const subA = easeOutExpo(range(t, 20.4, 21.2));
    ctx.globalAlpha = alpha * subA;
    ctx.fillStyle = '#a1a1aa';
    ctx.font = '400 26px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('SHA-256 hash chain  ·  Signed checkpoints  ·  SOC 2 JSON & CSV export', W / 2, 520);
    ctx.restore();
  }

  // SCENE 5 (23.0s - 26.8s): Polyglot Zero-Dep Architecture
  if (t >= 22.9 && t < 27.0) {
    const enter = easeOutExpo(range(t, 23.0, 23.7));
    const exit = 1 - range(t, 26.2, 27.0);
    const alpha = enter * exit;

    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.textAlign = 'center';
    ctx.fillStyle = '#fafafa';
    ctx.font = '600 52px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('Zero runtime dependencies.', W / 2, 210);

    const pills = ['Node.js 24 Gateway', 'Rust Scanner CLI', 'Python @guard_tool SDK'];
    const pW = 460;
    const pGap = 40;
    const pStart = (W - (pW * 3 + pGap * 2)) / 2;

    pills.forEach((p, i) => {
      const pa = easeOutExpo(range(t, 23.6 + i * 0.45, 24.2 + i * 0.45));
      const px = pStart + i * (pW + pGap);
      ctx.globalAlpha = alpha * pa;
      ctx.fillStyle = '#18181b';
      ctx.strokeStyle = '#3f3f46';
      ctx.lineWidth = 1.5;
      roundRect(px, 315, pW, 108, 999);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = '#fafafa';
      ctx.font = '600 28px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
      ctx.fillText(p, px + pW / 2, 378);
    });

    ctx.globalAlpha = alpha;
    ctx.fillStyle = '#71717a';
    ctx.font = '500 24px ui-monospace, Menlo, monospace';
    ctx.fillText('Apache-2.0 Open Source  ·  Linux · macOS · Windows · Docker', W / 2, 520);
    ctx.restore();
  }

  // SCENE 6 (26.6s - 30.0s): Apple-Grade End Card
  if (t >= 26.6) {
    const enter = easeOutExpo(range(t, 26.6, 27.6));
    ctx.save();
    ctx.globalAlpha = enter;
    drawShield(W / 2, 200, 84, enter, '#fafafa');

    ctx.textAlign = 'center';
    ctx.fillStyle = '#fafafa';
    ctx.font = '700 76px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('CiphraGate.', W / 2, 345);

    ctx.fillStyle = '#a1a1aa';
    ctx.font = '400 30px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
    ctx.fillText('Security for AI agents. Built by Mohammed Zayer Alam.', W / 2, 412);

    ctx.fillStyle = '#fafafa';
    ctx.font = '600 24px ui-monospace, Menlo, monospace';
    ctx.fillText('github.com/zayeralam/ciphragate', W / 2, 500);
    ctx.restore();
  }
}

function tick(now) {
  const dt = (now - lastFrameTs) / 1000;
  lastFrameTs = now;
  if (playing) {
    currentTime += dt;
    if (currentTime >= DURATION) {
      currentTime = DURATION;
      playing = false;
      playBtn.textContent = 'Play';
    }
  }
  renderFrame(currentTime);
  scrubber.value = String(currentTime.toFixed(2));
  timeReadout.textContent = `${currentTime.toFixed(1).padStart(4, '0')}s / 30.0s`;
  requestAnimationFrame(tick);
}

playBtn.addEventListener('click', () => {
  if (currentTime >= DURATION) currentTime = 0;
  playing = !playing;
  playBtn.textContent = playing ? 'Pause' : 'Play';
});

replayBtn.addEventListener('click', () => {
  currentTime = 0;
  playing = true;
  playBtn.textContent = 'Pause';
});

scrubber.addEventListener('input', () => {
  currentTime = Number(scrubber.value);
  playing = false;
  playBtn.textContent = 'Play';
});

exportBtn.addEventListener('click', async () => {
  if (typeof MediaRecorder === 'undefined' || !canvas.captureStream) {
    alert('MediaRecorder is not supported in this browser.');
    return;
  }
  exportBtn.disabled = true;
  exportBtn.textContent = 'Rendering 30s 26:9 Video...';

  const stream = canvas.captureStream(60);
  const recorder = new MediaRecorder(stream, { mimeType: 'video/webm;codecs=vp9' });
  const chunks = [];
  recorder.ondataavailable = (e) => {
    if (e.data.size > 0) chunks.push(e.data);
  };
  recorder.onstop = () => {
    const blob = new Blob(chunks, { type: 'video/webm' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ciphragate-launch-26x9.webm';
    a.click();
    URL.revokeObjectURL(url);
    exportBtn.disabled = false;
    exportBtn.textContent = 'Export 30s 26:9 Video (.webm)';
  };

  currentTime = 0;
  playing = true;
  playBtn.textContent = 'Pause';
  recorder.start();
  setTimeout(() => {
    if (recorder.state === 'recording') recorder.stop();
  }, 30200);
});

requestAnimationFrame(tick);
