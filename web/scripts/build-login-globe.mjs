// Optional asset generation: node scripts/build-login-globe.mjs
// Natural Earth 1:110m, public domain (world-atlas). Keep map libraries out of sign-in.
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { geoContains } from 'd3-geo';
import { feature } from 'topojson-client';

const atlas = JSON.parse(readFileSync(createRequire(import.meta.url).resolve('world-atlas/land-110m.json'), 'utf8'));
const land = feature(atlas, atlas.objects.land);
const rows = [];
// Reduce the number of longitude samples towards the poles for even dot spacing.
// Rows store [latitude in degrees, number of samples, start, end (exclusive), ...].
for (let row = -79; row <= 79; row++) {
  const latitude = row * (360 / 320);
  const samples = Math.round(320 * Math.cos((latitude * Math.PI) / 180));
  const spans = [latitude, samples];
  let inside = false;
  for (let i = 0; i <= samples; i++) {
    const hit = i < samples && geoContains(land, [(i / samples) * 360 - 180, latitude]);
    if (hit !== inside) spans.push(i);
    inside = hit;
  }
  if (spans.length > 2) rows.push(JSON.stringify(spans));
}
const target = fileURLToPath(new URL('../src/pages/Login/globe-land.json', import.meta.url));
const temp = target + '.' + process.pid + '.tmp';
writeFileSync(temp, '[\n  ' + rows.join(',\n  ') + '\n]\n');
renameSync(temp, target);
console.log('Generated ' + rows.length + ' rows of land samples.');
