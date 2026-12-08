/**
 * 실행 모드.
 *
 * - 로컬 개발(`npm run dev`): DEMO_MODE=true → 테스트용 시드 데이터 표시
 * - 프로덕션 빌드(`npm run build`, Vercel): DEMO_MODE=false → 업로드/분석된 데이터만 표시
 *
 * `import.meta.env.DEV`는 Vite가 빌드 시 정적으로 치환하므로, 프로덕션 번들에는
 * 시드 데이터 분기가 남지 않는다.
 */
export const DEMO_MODE: boolean = import.meta.env.DEV;

export const PRODUCTION_MODE: boolean = !DEMO_MODE;
