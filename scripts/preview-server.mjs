import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const rootReq = createRequire(import.meta.url);
const wxtReq = createRequire(rootReq.resolve('wxt'));
const reactModuleReq = createRequire(rootReq.resolve('@wxt-dev/module-react'));

const { createServer } = await import(wxtReq.resolve('vite'));
const reactPlugin = (await import(reactModuleReq.resolve('@vitejs/plugin-react'))).default;

const server = await createServer({
  root: rootDir,
  plugins: [reactPlugin(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port: 5179,
    strictPort: true,
  },
  configureServer(srv) {
    srv.middlewares.use((req, res, next) => {
      if (req.url === '/') {
        res.writeHead(302, { Location: '/preview/index.html' });
        res.end();
        return;
      }
      next();
    });
  },
});

await server.listen();
console.log('[ZeroLatch Preview] Running at http://127.0.0.1:5179/preview/index.html');
