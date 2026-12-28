import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { geoContains } from 'd3-geo';
import { feature } from 'topojson-client';
import { describe, expect, it } from 'vitest';
import { flightPath, landPoints, landStations, position, projection } from './globeGeometry';

describe('sign-in globe', () => {
  const dots = landPoints();
  const stations = landStations(dots);

  it('anchors every station on a visible dot and on land at higher resolution', () => {
    // This independent, detailed coastline is test-only; the page ships just the sparse dot rows.
    const path = createRequire(import.meta.url).resolve('world-atlas/land-10m.json');
    const topology = JSON.parse(readFileSync(path, 'utf8'));
    const land = feature(topology, topology.objects.land);
    const samples = new Set(dots);
    const anchors = Object.values(stations);
    expect(new Set(anchors).size).toBe(anchors.length);
    for (const [name, anchor] of Object.entries(stations)) {
      expect(samples.has(anchor), name).toBe(true);
      const lon = Math.atan2(anchor.y, anchor.x) * 180 / Math.PI;
      const lat = Math.asin(anchor.z) * 180 / Math.PI;
      expect(geoContains(land, [lon, lat]), name).toBe(true);
    }
  });

  it('rotates sites through the far hemisphere without detaching either end of a flight', () => {
    const { delhi, china } = stations;
    const path = flightPath(delhi, china, 0.26);
    expect(projection(0)(delhi).z).toBeGreaterThan(0);
    expect(projection(36)(delhi).z).toBeLessThan(0);
    expect(projection(5)(delhi).x - projection(0)(delhi).x).toBeGreaterThan(40);
    expect(projection(72)(delhi).x).toBeCloseTo(projection(0)(delhi).x);
    for (let seconds = 0; seconds < 72; seconds += 2) {
      const project = projection(seconds);
      expect(project(path[0])).toEqual(project(delhi));
      expect(project(path[path.length - 1])).toEqual(project(china));
    }
  });

  it('shares one camera and a stable radius between the grid and land dots', () => {
    const front = projection(0)(position(100, 18));
    expect(front.x).toBeCloseTo(244);
    expect(front.y).toBeCloseTo(358);
    expect(front.z).toBeCloseTo(1);
    for (const anchor of Object.values(stations)) {
      const { x, y, z } = projection(19)(anchor);
      expect(Math.hypot((x - 244) / 247, (y - 358) / 247, z)).toBeCloseTo(1);
    }
  });
});
