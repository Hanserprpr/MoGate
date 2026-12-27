import { Logo } from './Logo'

export function Gateway() {
  return (
    <svg className="login-gateway" viewBox="-340 -290 680 580" aria-hidden="true" fill="none">
      <defs>
        <linearGradient id="mg-edge">
          <stop stopColor="var(--accent-cyber)" />
          <stop offset=".5" stopColor="var(--accent-primary)" />
          <stop offset="1" stopColor="var(--brand-from)" />
        </linearGradient>
        <linearGradient id="mg-glass" x2="0%" y2="100%">
          <stop stopColor="var(--accent-primary)" stopOpacity=".28" />
          <stop offset="1" stopColor="var(--bg-surface)" stopOpacity=".9" />
        </linearGradient>
        <path id="mg-wafer" d="M-152 -7L-12 -85Q0 -92 12 -85L152 -7Q164 0 152 7L12 85Q0 92 -12 85L-152 7Q-164 0 -152 -7Z" />
        <path id="mg-traces" d="M62 60l138 77h77l88 49M45 75l135 75v43l160 90M32 84l125 70v46l100 56M13 90l106 59v72l112 63M77 52l122 68h88l75 42M100 40l86 48h117l46 26M124 28l83 46h94M160 17l75 42h112M169 4l65 37h21" />
      </defs>
      <g transform="translate(0 80)" stroke="var(--accent-primary)">
        {[1, -1].map(x => [1, -1].map(y => (
          <g key={x + '/' + y} transform={`scale(${x} ${y})`}>
            <use href="#mg-traces" opacity=".3" />
            <use href="#mg-traces" className="login-trace-pulse" strokeDasharray="14 238" strokeWidth="2" />
            <g fill="var(--bg-canvas)">
              <circle cx="157" cy="200" r="3" />
              <circle cx="199" cy="120" r="3" />
              <circle cx="255" cy="41" r="3" />
              <circle cx="301" cy="74" r="3" />
            </g>
          </g>
        )))}
        <use href="#mg-wafer" transform="scale(1.15)" opacity=".48" strokeDasharray="4 5" />
      </g>
      {[80, 32, -16, -64].map(y => (
        <g key={y} transform={`translate(0 ${y})`} stroke="url(#mg-edge)" strokeLinejoin="round">
          <path fill="var(--bg-elevated)" d="M-158 0v12q0 4 6 7l140 78q12 7 24 0l140 -78q6 -3 6 -7V0Z" />
          <use href="#mg-wafer" fill="var(--bg-surface)" fillOpacity=".8" />
          <use href="#mg-wafer" fill="url(#mg-glass)" />
          <use href="#mg-wafer" transform="scale(.88)" opacity=".6" strokeDasharray="3 4" />
          <path d="M21 83l21 -12m5 -3 4 -2m5 -3 4 -2" stroke="var(--accent-text)" strokeWidth="3" />
        </g>
      ))}
      <g transform="translate(0 -75) scale(1 .61) rotate(45) translate(-62 -62)" color="var(--accent-text)">
        <g opacity=".25" transform="translate(5 5)"><Logo size={124} /></g>
        <Logo size={124} />
      </g>
    </svg>
  )
}
