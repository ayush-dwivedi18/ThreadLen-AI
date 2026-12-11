// ThreadLen AI - Canvas Speedometer & Gauge Visualizer

function drawThreatGauge(score, severity) {
  const canvas = document.getElementById('gauge-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const width = canvas.width;
  const height = canvas.height;
  const centerX = width / 2;
  const centerY = height / 2;
  const radius = 52;

  ctx.clearRect(0, 0, width, height);

  // Background Arc
  ctx.beginPath();
  ctx.arc(centerX, centerY, radius, 0.75 * Math.PI, 2.25 * Math.PI, false);
  ctx.lineWidth = 10;
  ctx.strokeStyle = '#1e293b';
  ctx.lineCap = 'round';
  ctx.stroke();

  // Color selection based on score
  let strokeColor = '#22c55e'; // Green
  if (score >= 75) strokeColor = '#ef4444'; // Red
  else if (score >= 50) strokeColor = '#f97316'; // Orange
  else if (score >= 25) strokeColor = '#eab308'; // Yellow

  // Progress Arc
  const progressPercent = Math.min(Math.max(score, 0), 100) / 100;
  const startAngle = 0.75 * Math.PI;
  const endAngle = startAngle + (progressPercent * 1.5 * Math.PI);

  if (progressPercent > 0.02) {
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, startAngle, endAngle, false);
    ctx.lineWidth = 10;
    ctx.strokeStyle = strokeColor;
    ctx.lineCap = 'round';
    ctx.stroke();
  }
}
