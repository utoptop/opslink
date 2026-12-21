import { useI18n } from '../lib/i18n';

// Pure SVG keeps the sign-in page local and uses the selected palette.
export function LoginArtwork() {
  const zh = useI18n().locale === 'zh';
  return (
    <div className="login-visual">
      <svg aria-hidden="true" viewBox="0 0 640 440" fill="none">
        <defs>
          <linearGradient id="blade" x1="0" y1="0" x2="1" y2="1">
            <stop stopColor="var(--bg-elevated)" />
            <stop offset="1" stopColor="var(--bg-canvas)" />
          </linearGradient>
          <linearGradient id="cap" x1="0" y1="0" x2="1" y2="0.9">
            <stop stopColor="var(--accent)" stopOpacity=".72" />
            <stop offset=".52" stopColor="var(--accent)" stopOpacity=".25" />
            <stop offset="1" stopColor="var(--sky)" stopOpacity=".16" />
          </linearGradient>
          <radialGradient id="fade-plane">
            <stop stopColor="white" />
            <stop offset="1" stopColor="black" />
          </radialGradient>
          <pattern id="mesh" width="80" height="44" patternUnits="userSpaceOnUse">
            <path d="m0 0 80 44m0-44L0 44" stroke="var(--sky)" strokeWidth=".8" />
            <circle cx="40" cy="22" r="1.6" fill="currentColor" />
          </pattern>
          <mask id="field">
            <ellipse cx="320" cy="252" rx="350" ry="210" fill="url(#fade-plane)" />
          </mask>
          <g id="rack">
            <path
              d="M-128 0v32q0 7 9 12L-12 102q12 6 24 0l107-58q9-5 9-12V0"
              fill="url(#blade)"
              stroke="currentColor"
              strokeOpacity=".65"
            />
            <path
              d="m6-67 115 62q14 7 0 14L9 70q-9 5-18 0L-121 9q-14-7 0-14l115-62q6-3 12 0Z"
              fill="var(--bg-panel)"
              stroke="currentColor"
            />
            <path
              d="m6-67 115 62q14 7 0 14L9 70q-9 5-18 0L-121 9q-14-7 0-14l115-62q6-3 12 0Z"
              fill="url(#cap)"
            />
            <path d="m-105 34 48 26" stroke="currentColor" strokeWidth="4" strokeLinecap="round" />
            <path
              d="m30 74 72-39"
              stroke="var(--sky)"
              strokeOpacity=".32"
              strokeWidth="10"
              strokeDasharray="2 4"
            />
            {[0, 1, 2].map((n) => (
              <circle
                key={n}
                cx={-40 + n * 10}
                cy={69 + n * 5.3}
                r="2.3"
                fill="currentColor"
                opacity={1 - n * 0.25}
              />
            ))}
          </g>
          <g id="port">
            <path d="M-26 0v10L0 24l26-14V0" fill="url(#blade)" stroke="currentColor" />
            <path d="M-26 0 0-14 26 0 0 14Z" fill="var(--bg-panel)" stroke="currentColor" />
            <path d="M-12 0 0-6 12 0 0 6Z" fill="currentColor" />
            <path d="M0 0v-46" stroke="currentColor" strokeDasharray="2 4" />
            <circle cy="-46" r="3" fill="currentColor" />
            <circle cy="-46" r="7" stroke="currentColor" opacity=".4" />
          </g>
        </defs>
        <rect width="640" height="440" fill="url(#mesh)" opacity=".43" mask="url(#field)" />
        {[
          'M320 226 170 308H95L51 284',
          'M320 226 172 145H102L66 165',
          'M320 226 470 308H536L580 284',
          'M320 226 468 145H538L574 165',
          'M320 226 155 316v31l56 31',
          'M320 226 485 316v31l-56 31',
        ].map((d, i) => (
          <g key={d} stroke={i % 2 ? 'var(--sky)' : 'currentColor'}>
            <path d={d} strokeOpacity=".36" strokeWidth="1.5" />
            <path
              d={d}
              className="circuit"
              pathLength={100}
              strokeWidth="2.5"
              strokeLinecap="round"
              style={{ animationDelay: -i * 0.47 + 's' }}
            />
          </g>
        ))}
        {[
          [51, 284],
          [66, 165],
          [580, 284],
          [574, 165],
          [211, 378],
          [429, 378],
        ].map(([x, y], i) => (
          <use key={x} href="#port" color={i % 2 ? 'var(--sky)' : 'var(--accent)'} x={x} y={y} />
        ))}
        <path
          d="m152 240 168 92 168-92"
          stroke="currentColor"
          strokeWidth="15"
          opacity=".3"
          style={{ filter: 'blur(12px)' }}
        />
        {[213, 158, 103].map((y) => (
          <use href="#rack" key={y} x="320" y={y} />
        ))}
        <path
          d="m277 97 29-15 0 31m17 9 35-18"
          stroke="var(--text-primary)"
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeWidth="8"
        />
      </svg>
      <div>
        <h2>{zh ? '连接主机，掌握运行状态' : 'Your infrastructure, connected'}</h2>
        <p>
          {zh
            ? '在同一个工作区管理终端、监控和项目部署。'
            : 'Manage terminals, monitoring and deployments in one workspace.'}
        </p>
      </div>
    </div>
  );
}
