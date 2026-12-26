import { fileURLToPath } from 'node:url';
import { loadEnv, type Plugin } from 'vite';
import { defineConfig } from 'vitest/config';

const root = (file: string) => fileURLToPath(new URL(file, import.meta.url));

/** Adds a canonical link when VITE_SITE_URL is set. The domain is never hard-coded. */
function canonical(siteUrl: string): Plugin {
  return {
    name: 'mailcheckr-canonical',
    transformIndexHtml(html, ctx) {
      if (!siteUrl) return html;
      const path = ctx.path === '/index.html' ? '/' : ctx.path;
      return { html, tags: [{ tag: 'link', attrs: { rel: 'canonical', href: new URL(path, siteUrl).href }, injectTo: 'head' }] };
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  return {
    plugins: [canonical((env.VITE_SITE_URL ?? '').trim())],
    build: {
      target: 'es2022',
      sourcemap: false,
      rollupOptions: {
        input: { main: root('./index.html'), privacy: root('./privacy.html') },
      },
    },
    test: {
      include: ['tests/unit/**/*.test.ts', 'tests/functions/**/*.test.ts'],
      environment: 'node',
    },
  };
});
