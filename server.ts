import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createApiApp } from './server/app.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  // [P7] 시크릿 fail-closed 게이트 — 운영(NODE_ENV=production)에서 AUTH_SECRET
  // (better-auth/JWT 세션 서명 키)이 미설정이나 32자 미만이면 기동을 중단한다.
  // 약한/누락된 시크릿으로 세션을 서명하는 것보다 차라리 죽는 게 안전하다.
  // 로컬(dev/test)에서는 기존 경로를 유지한다. 생성: openssl rand -base64 48
  if (process.env.NODE_ENV === 'production') {
    const secret = process.env.AUTH_SECRET;
    if (!secret || secret.length < 32) {
      console.error(
        '[auth] 치명 오류: 운영 환경에서 AUTH_SECRET이 없거나 32자 미만입니다 — 서버 기동을 중단합니다(fail-closed). ' +
          'openssl rand -base64 48 로 시크릿을 생성해 .env/환경 변수에 설정하세요.'
      );
      process.exit(1);
    }
  }

  const app = createApiApp();
  const PORT = Number(process.env.PORT) || 3000;

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ThreatGraph SecOps server running on http://localhost:${PORT}`);
  });
}

startServer();
