import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const outFile = resolve(__dirname, '../mcp/panel/panel.html');

// 1. 打包前端 JS（内联 @modelcontextprotocol/ext-apps SDK，无外部网络请求）
const jsResult = await esbuild.build({
  entryPoints: [resolve(__dirname, 'app.js')],
  bundle: true,
  minify: true,
  treeShaking: true,
  legalComments: 'none',
  format: 'iife',
  write: false,
  target: ['es2022'],
});
const bundledJs = jsResult.outputFiles[0].text;

// 2. 压缩 CSS
const cssSource = readFileSync(resolve(__dirname, 'styles.css'), 'utf-8');
const cssResult = await esbuild.transform(cssSource, {
  loader: 'css',
  minify: true,
});
const bundledCss = cssResult.code;

// 3. 拼装自包含单文件 HTML
const template = readFileSync(resolve(__dirname, 'index.html'), 'utf-8');
const finalHtml = template
  .replace('<!--INLINE_CSS-->', () => `<style>${bundledCss}</style>`)
  .replace('<!--INLINE_JS-->', () => `<script>${bundledJs}</script>`);

mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, finalHtml, 'utf-8');
console.log(`Built self-contained panel: ${outFile} (${Buffer.byteLength(finalHtml, 'utf-8')} bytes)`);
