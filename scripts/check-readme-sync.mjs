#!/usr/bin/env node
import { readFileSync, existsSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const READMES = [
  'README.md',
  'README-en.md',
  'README-zh-TW.md',
  'README-ja.md',
  'README-ko.md',
  'README-hi.md',
  'README-es.md',
  'README-pt.md',
  'README-fr.md',
  'README-de.md',
  'README-ru.md',
];

const CONFIG_HEADING_RE =
  /^##\s+(?:Configuration|Config|Configuración|Configuração|Konfiguration|Конфигурация|Настройка|配置|配置项|配置说明|配置說明|設定|설정|कॉन्फ़िगरेशन|कॉन्फ़िगर)(?=\s|$)/imu;

const HEADER_CELLS = new Set([
  'Key',
  'Field',
  '键',
  '鍵',
  'キー',
  '키',
  'कुंजी',
  'Clave',
  'Chave',
  'Clé',
  'Schlüssel',
  'Ключ',
]);

function countH2(content) {
  const withoutFences = content.replace(/```[\s\S]*?```/g, '');
  return (withoutFences.match(/^##\s+/gm) || []).length;
}

function extractInstallCommands(content) {
  const matches = content.match(/dsh plugin\s+--profile\s+\S+\s+add\s+[a-z0-9@/_-]+/g) || [];
  return [...new Set(matches)].sort();
}

function extractConfigKeys(content) {
  const headingMatch = CONFIG_HEADING_RE.exec(content);
  if (!headingMatch) return null;
  const startIdx = headingMatch.index + headingMatch[0].length;
  const rest = content.slice(startIdx);
  const nextH2 = rest.search(/^##\s+/m);
  const section = nextH2 === -1 ? rest : rest.slice(0, nextH2);
  const keys = [];
  for (const line of section.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('|')) continue;
    const cols = trimmed.split('|').map((c) => c.trim());
    if (cols.length < 3) continue;
    const firstCell = cols[1];
    if (!firstCell || /^-+:?$|^:?-+:?$/.test(firstCell) || HEADER_CELLS.has(firstCell)) continue;
    const codeMatch = firstCell.match(/`([^`]+)`/);
    if (codeMatch) keys.push(codeMatch[1]);
  }
  return keys;
}

const errors = [];
const parsed = new Map();

for (const file of READMES) {
  const abs = resolve(ROOT, file);
  if (!existsSync(abs)) {
    errors.push(`Missing required README: ${file}`);
    continue;
  }
  const content = readFileSync(abs, 'utf8');
  parsed.set(file, {
    content,
    h2Count: countH2(content),
    installCmds: extractInstallCommands(content),
    configKeys: extractConfigKeys(content),
  });
}

const base = parsed.get('README.md');
if (base) {
  if (base.installCmds.length === 0) {
    errors.push('README.md: missing install command');
  }
  for (const [file, info] of parsed.entries()) {
    if (info.h2Count !== base.h2Count) {
      errors.push(`${file}: H2 section count (${info.h2Count}) differs from README.md (${base.h2Count})`);
    }
    if (JSON.stringify(info.installCmds) !== JSON.stringify(base.installCmds)) {
      errors.push(
        `${file}: install commands (${JSON.stringify(info.installCmds)}) differ from README.md (${JSON.stringify(base.installCmds)})`
      );
    }
    if (info.configKeys === null) {
      errors.push(`${file}: missing Configuration section`);
    } else if (JSON.stringify(info.configKeys) !== JSON.stringify(base.configKeys)) {
      errors.push(
        `${file}: config keys (${JSON.stringify(info.configKeys)}) differ from README.md (${JSON.stringify(base.configKeys)})`
      );
    }
    for (const peer of READMES) {
      if (peer === file) continue;
      if (!info.content.includes(`(${peer})`)) {
        errors.push(`${file}: language switcher missing link to ${peer}`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error('README sync check failed:\n' + errors.map((e) => `  - ${e}`).join('\n'));
  process.exit(1);
}

console.log(`OK: All ${READMES.length} README files are structurally synchronized (H2=${base.h2Count}, keys=${base.configKeys.length}).`);
