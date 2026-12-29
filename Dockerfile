# ThreatGraph SecOps — 로컬 Docker 배포용 이미지 (Vercel 대체)
# server.ts 단일 프로세스(Express API + dist 정적 서빙)를 tsx로 실행한다.
# 빌드 산출물(dist)과 소스(server/, src/)를 함께 담아 `npm start`와 동일하게 기동한다.

# ── 빌드 스테이지: Vite 프로덕션 번들 ─────────────────────────────────────
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# ── 런타임 스테이지: 프로덕션 의존성 + tsx + 빌드 산출물 ───────────────────
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production \
    PORT=3000
WORKDIR /app

COPY package.json package-lock.json ./
# tsx(devDependency)가 서버의 TS 직접 실행에 필요하므로 락파일 그대로 설치된
# 전체 node_modules를 빌드 스테이지에서 복사한다. (tsx 별도 설치 시 esbuild
# 번들 버전 검증 오류가 발생해 락파일 설치본을 그대로 재사용한다.)
COPY --from=build /app/node_modules ./node_modules

COPY --from=build /app/dist ./dist
COPY server ./server
COPY src ./src
COPY server.ts tsconfig.json ./
COPY docker ./docker
RUN mkdir -p .data && chown -R node:node .data

USER node
EXPOSE 3000
ENTRYPOINT ["sh", "/app/docker/entrypoint.sh"]
