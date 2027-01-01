import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const outFile = resolve(repoRoot, 'mcp/panel/panel.html');

// 0. 版本号唯一来源：plugin.json
const pluginVersion = JSON.parse(readFileSync(resolve(repoRoot, 'plugin.json'), 'utf-8')).version;
if (typeof pluginVersion !== 'string' || !pluginVersion) {
  throw new Error('plugin.json 缺少合法 version 字段');
}

// 源码哈希：与 hooks/privacy_scanner.py 的 compute_panel_src_hash 保持完全一致的规则
const HASH_SOURCES = [
  'ui-src/app.js',
  'ui-src/constants.js',
  'ui-src/delivery.js',
  'ui-src/session_guide.js',
  'ui-src/views.js',
  'ui-src/index.html',
  'ui-src/styles.css',
  'ui-src/build.mjs',
];
const hasher = createHash('sha256');
for (const rel of HASH_SOURCES) {
  const text = readFileSync(resolve(repoRoot, rel), 'utf-8').replace(/\r\n/g, '\n');
  hasher.update(`${rel}\n${text}\n`, 'utf-8');
}
hasher.update(`version:${pluginVersion}\n`, 'utf-8');
const srcHash = hasher.digest('hex');

// 1. 打包前端 JS（内联 @modelcontextprotocol/ext-apps SDK，无外部网络请求）
// zod 的多语言错误文案（locales/index.js，约 265 KB）面板用不到，替换为空模块；默认 en 文案由 zod 单独导入不受影响
const stripZodLocales = {
  name: 'strip-zod-locales',
  setup(build) {
    build.onResolve({ filter: /locales\/index\.js$/ }, (args) =>
      /[\\/]zod[\\/]/.test(args.importer) ? { path: 'zod-locales', namespace: 'empty' } : undefined);
    build.onLoad({ filter: /.*/, namespace: 'empty' }, () => ({ contents: 'export {}', loader: 'js' }));
  },
};
const jsResult = await esbuild.build({
  entryPoints: [resolve(__dirname, 'app.js')],
  bundle: true,
  minify: true,
  treeShaking: true,
  legalComments: 'none',
  format: 'iife',
  write: false,
  target: ['es2022'],
  plugins: [stripZodLocales],
  define: { __AGY_PILOT_VERSION__: JSON.stringify(pluginVersion) },
});
const bundledJs = jsResult.outputFiles[0].text;

// 2. 压缩 CSS
const cssSource = readFileSync(resolve(__dirname, 'styles.css'), 'utf-8');
const cssResult = await esbuild.transform(cssSource, {
  loader: 'css',
  minify: true,
});
const bundledCss = cssResult.code;

// 3. 拼装自包含单文件 HTML，并写入源码哈希戳供离线判断产物是否过期
const template = readFileSync(resolve(__dirname, 'index.html'), 'utf-8');
const finalHtml = template
  .replace('<!--SRC_HASH-->', () => `<!-- agy-pilot-src-hash:${srcHash} -->`)
  .replaceAll('__AGY_PILOT_VERSION__', () => pluginVersion)
  .replace('<!--INLINE_CSS-->', () => `<style>${bundledCss}</style>`)
  .replace('<!--INLINE_JS-->', () => `<script>${bundledJs}</script>`);

mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, finalHtml, 'utf-8');
console.log(
  `Built self-contained panel: ${outFile} (${Buffer.byteLength(finalHtml, 'utf-8')} bytes, v${pluginVersion}, src-hash ${srcHash.slice(0, 12)})`
);
