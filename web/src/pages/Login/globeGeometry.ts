import rows from './globe-land.json';

// The land, grid, network hubs and routes all live in the same unit sphere.
// Only the camera changes each frame, including for nodes near the horizon.
export type Point = { x: number; y: number; z: number };
const degree = Math.PI / 180;
const tilt = -18 * degree;
const roll = -11 * degree;
const cosTilt = Math.cos(tilt);
const sinTilt = Math.sin(tilt);
const cosRoll = Math.cos(roll);
const sinRoll = Math.sin(roll);

export function position(longitude: number, latitude: number): Point {
  const radius = Math.cos(latitude * degree);
  return {
    x: radius * Math.cos(longitude * degree),
    y: radius * Math.sin(longitude * degree),
    z: Math.sin(latitude * degree),
  };
}

// Orthographic camera. Positive z faces the viewer, negative z is behind the globe.
export function projection(seconds: number) {
  const angle = (-100 + 5 * seconds) * degree;
  const sin = Math.sin(angle);
  const cos = Math.cos(angle);
  return ({ x, y, z }: Point, out: Point = { x: 0, y: 0, z: 0 }) => {
    const east = x * sin + y * cos;
    const front = x * cos - y * sin;
    const north = z * cosTilt + front * sinTilt;
    out.x = 244 + 247 * (east * cosRoll - north * sinRoll);
    out.y = 358 - 247 * (north * cosRoll + east * sinRoll);
    out.z = front * cosTilt - z * sinTilt;
    return out;
  };
}

// Sample an elevated great-circle route once. Packets interpolate along the
// very same samples that form the stroke, rather than a second screen path.
export function flightPath(a: Point, b: Point, height: number) {
  const distance = Math.acos(Math.max(-1, Math.min(1, a.x * b.x + a.y * b.y + a.z * b.z)));
  const steps = 48;
  const samples = [a];
  for (let i = 1; i < steps; i++) {
    const t = i / steps;
    const radius = 1 + Math.sin(t * Math.PI) * height;
    const scale = radius / Math.sin(distance);
    const start = scale * Math.sin((1 - t) * distance);
    const end = scale * Math.sin(t * distance);
    samples.push({ x: start * a.x + end * b.x, y: start * a.y + end * b.y, z: start * a.z + end * b.z });
  }
  samples.push(b);
  return samples;
}

export function landPoints() {
  const points: Point[] = [];
  // Compact latitude rows generated offline by scripts/build-login-globe.mjs.
  for (const [latitude, count, ...spans] of rows) {
    for (let j = 0; j < spans.length; j += 2) {
      for (let i = spans[j]; i < spans[j + 1]; i++) {
        points.push(position((i / count) * 360 - 180, latitude));
      }
    }
  }
  return points;
}

// A station is a reference to a rendered land dot, never an arbitrary point
// on the water. Prefer inland samples; do not invent dots on small islands
// that the illustration's grid does not resolve.
export function landStations(land: Point[]) {
  const nearest = (lon: number, lat: number) => {
    const target = position(lon, lat);
    let best = -Infinity;
    let anchor = land[0];
    for (const p of land) {
      const score = p.x * target.x + p.y * target.y + p.z * target.z;
      if (score > best) {
        best = score;
        anchor = p;
      }
    }
    return anchor;
  };
  return {
    arabia: nearest(56, 24), delhi: nearest(77, 29), china: nearest(119.4, 31.5),
    sumatra: nearest(102, 1), luzon: nearest(121, 16.8), honshu: nearest(138.5, 36),
    siberia: nearest(83, 55), anatolia: nearest(31, 39.4), britain: nearest(-2, 51.75),
    iceland: nearest(-20, 65), nigeria: nearest(4, 8), kenya: nearest(36.8, -1.3),
    northeast: nearest(-76, 41.6), texas: nearest(-97, 32.8), colombia: nearest(-74, 6),
    cascades: nearest(-122, 47.6), alaska: nearest(-151, 62), kamchatka: nearest(159.2, 56.6),
  };
}
