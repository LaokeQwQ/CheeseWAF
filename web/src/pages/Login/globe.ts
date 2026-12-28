import { flightPath, landPoints, landStations, position, projection } from './globeGeometry';

const blue = '#1970eb';
const teal = '#009c88';
const amber = '#f0a21c';
const attack = '#ec4055';
const tau = 2 * Math.PI;

// Decorative network, not live telemetry. Only land stations have round markers.
type Hub = keyof ReturnType<typeof landStations>;
const accents: Partial<Record<Hub, string>> = {
  china: teal, sumatra: teal, luzon: amber, anatolia: amber, iceland: amber,
  kenya: amber, northeast: teal, colombia: amber, alaska: amber,
  siberia: attack, nigeria: attack, texas: attack, kamchatka: attack,
};
const routes: [from: Hub, to: Hub, altitude: number, dashed?: boolean][] = [
  ['arabia', 'china', 0.56], ['delhi', 'china', 0.26], ['china', 'luzon', 0.11],
  ['china', 'honshu', 0.17], ['siberia', 'china', 0.24], ['luzon', 'sumatra', 0.1, true],
  ['anatolia', 'siberia', 0.23], ['arabia', 'delhi', 0.08, true], ['delhi', 'sumatra', 0.16, true],
  ['britain', 'anatolia', 0.12, true], ['anatolia', 'arabia', 0.14], ['arabia', 'kenya', 0.14, true],
  ['britain', 'nigeria', 0.19], ['kenya', 'nigeria', 0.13, true], ['nigeria', 'arabia', 0.36],
  ['northeast', 'britain', 0.22], ['northeast', 'iceland', 0.11, true], ['iceland', 'britain', 0.12],
  ['colombia', 'northeast', 0.14], ['texas', 'northeast', 0.12], ['cascades', 'northeast', 0.21],
  ['cascades', 'texas', 0.11], ['colombia', 'texas', 0.13, true], ['cascades', 'alaska', 0.11, true],
  ['honshu', 'cascades', 0.16], ['alaska', 'kamchatka', 0.15], ['siberia', 'kamchatka', 0.14, true],
  ['kamchatka', 'honshu', 0.15], ['honshu', 'luzon', 0.12, true],
];

function gridLines() {
  const lines = [];
  for (let lon = -180; lon < 180; lon += 30) {
    lines.push(Array.from({ length: 61 }, (_, i) => position(lon, 90 - 3 * i)));
  }
  for (let lat = -30; lat <= 75; lat += 15) {
    lines.push(Array.from({ length: 121 }, (_, i) => position(3 * i, lat)));
  }
  return lines;
}

export function createGlobe(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const dots = landPoints();
  const lines = gridLines();
  const hubs = landStations(dots);
  const stations = (Object.keys(hubs) as Hub[]).map((name) => ({ anchor: hubs[name], color: accents[name] ?? blue }));
  const connections = routes.map(([a, b, height, dashed], index) => ({
    path: flightPath(hubs[a], hubs[b], height),
    attackRoute: accents[a] === attack && !dashed,
    dashed, duration: 2.5 + height * 5, phase: (index * 0.37 + 0.29) % 1,
  }));

  const land = ctx.createLinearGradient(0, 100, 414, 360);
  land.addColorStop(0, '#77beff');
  land.addColorStop(0.68, '#458bf0');
  land.addColorStop(1, '#1676e6');
  const links = ctx.createLinearGradient(5, 0, 392, 0);
  links.addColorStop(0, '#2076eb');
  links.addColorStop(0.5, '#208bea');
  links.addColorStop(1, teal);

  const dot = (x: number, y: number, r: number, color: string, opacity: number) => {
    ctx.globalAlpha = opacity;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, tau);
    ctx.fill();
  };

  const scratch = { x: 0, y: 0, z: 0 };
  const other = { x: 0, y: 0, z: 0 };
  const solidLine: number[] = [];
  const dashedLine = [4, 5];
  const paint = (seconds: number) => {
    canvas.dataset.globeRotation = seconds.toFixed(3);
    const project = projection(seconds);
    ctx.clearRect(0, 50, 414, 360);
    ctx.globalAlpha = 0.22;
    ctx.strokeStyle = '#609df4';
    ctx.lineWidth = 0.7;
    ctx.beginPath();
    for (const line of lines) {
      let connected = false;
      for (const point of line) {
        const { x, y, z } = project(point, scratch);
        if (z > 0) {
          if (connected) ctx.lineTo(x, y);
          else ctx.moveTo(x, y);
        }
        connected = z > 0;
      }
    }
    ctx.stroke();

    ctx.globalAlpha = 0.8;
    ctx.fillStyle = land;
    ctx.beginPath();
    for (const point of dots) {
      const { x, y, z } = project(point, scratch);
      if (z <= 0 || x < -2 || x > 416 || y > 412) continue;
      const radius = 0.36 + 0.91 * z;
      ctx.moveTo(x + radius, y);
      ctx.arc(x, y, radius, 0, tau);
    }
    ctx.fill();

    ctx.lineCap = 'round';
    for (const { path, duration, dashed, phase, attackRoute } of connections) {
      const start = project(path[0], scratch);
      const end = project(path[path.length - 1], other);
      // Hide a flight when either endpoint goes around the far side. Fade it
      // near the rim so a path never appears or disappears in a single frame.
      const opacity = Math.min(1, 5 * start.z, 5 * end.z);
      if (opacity <= 0) continue;
      ctx.globalAlpha = opacity;
      ctx.strokeStyle = attackRoute ? attack : links;
      ctx.lineWidth = dashed ? 1.05 : 1.45;
      ctx.setLineDash(dashed ? dashedLine : solidLine);
      ctx.beginPath();
      ctx.moveTo(start.x, start.y);
      for (let i = 1; i < path.length; i++) {
        const { x, y } = project(path[i], scratch);
        ctx.lineTo(x, y);
      }
      ctx.stroke();
      if (dashed) continue;
      // A streak follows the actual projected arc. Only grounded nodes are dots.
      const head = ((seconds / (attackRoute ? 2.3 : duration) + phase) % 1) * (path.length - 1);
      const tail = Math.max(0, head - 7);
      ctx.beginPath();
      for (let t = tail; t <= head; t++) {
        const i = Math.floor(t);
        const a = project(path[i], scratch);
        const b = project(path[i + 1], other);
        const x = a.x + (b.x - a.x) * (t - i);
        const y = a.y + (b.y - a.y) * (t - i);
        if (t === tail) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = attackRoute ? '#ff2949' : '#068bec';
      ctx.lineWidth = 3.2;
      ctx.globalAlpha = opacity * Math.min(0.88, head / 6, (path.length - 1 - head) / 6);
      ctx.stroke();
      ctx.strokeStyle = attackRoute ? '#ffb6ac' : '#c0f9ff';
      ctx.lineWidth = 1.3;
      ctx.stroke();
    }
    ctx.setLineDash(solidLine);
    for (const { anchor, color } of stations) {
      const { x, y, z } = project(anchor, scratch);
      if (z <= 0) continue;
      const alpha = Math.min(1, z * 5);
      const size = color === amber ? 3 : 4.6;
      if (color !== amber) {
        const pulse = (seconds / (color === attack ? 1.75 : 3) + anchor.x + 1) % 1;
        dot(x, y, 9 + 11 * pulse, color, 0.32 * (1 - pulse) * alpha);
        if (color === attack) {
          ctx.globalAlpha = alpha * (1 - pulse);
          ctx.strokeStyle = attack;
          ctx.lineWidth = 1.3;
          ctx.stroke();
        }
      }
      dot(x, y, size + 1.8, '#fff', alpha);
      dot(x, y, size, color, alpha);
    }
  };

  // Use the same 414 × 360 viewBox as the ocean, without supersampling 1× screens.
  let scale = 0;
  const resize = (pixelRatio: number, seconds: number) => {
    const next = Math.min(2, Math.max(1, pixelRatio || 1));
    if (scale === next) return;
    scale = next;
    canvas.width = Math.round(414 * scale);
    canvas.height = Math.round(360 * scale);
    ctx.setTransform(canvas.width / 414, 0, 0, canvas.height / 360, 0, -50 * canvas.height / 360);
    paint(seconds);
  };
  return { paint, resize };
}
