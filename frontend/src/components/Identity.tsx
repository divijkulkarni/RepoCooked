import React from "react";
import { CodeXml } from "lucide-react";
import { Link } from "react-router-dom";

export function Brand() {
  return (
    <Link className="rc-brand" to="/" aria-label="RepoCooked home">
      <svg aria-hidden="true" width="27" height="31" viewBox="0 0 28 36">
        <path
          fill="#ff8227"
          d="M24 1C20 10 1 13 1 25Q1 31 6 35C6 24 28 21 24 1"
        />
        <path fill="#fa590b" d="M26 14C23 21 9 24 14 35C17 29 30 26 26 14" />
        <path fill="#ffae42" d="M24 1C19 10 0 14 1 26C4 15 23 14 24 1" />
      </svg>
      <span>
        Repo<strong>Cooked</strong>
      </span>
    </Link>
  );
}

export function Furnace() {
  return (
    <svg className="furnace" viewBox="0 0 560 495" aria-hidden="true">
      <defs>
        <linearGradient id="fire" x1=".4" x2=".6" y2="1">
          <stop stopColor="#ffb040" />
          <stop offset=".52" stopColor="#ff640c" />
          <stop offset="1" stopColor="#f43c13" />
        </linearGradient>
        <linearGradient id="metal" x2=".9" y2=".8">
          <stop stopColor="#3a4c69" />
          <stop offset=".52" stopColor="#192337" />
          <stop offset="1" stopColor="#101825" />
        </linearGradient>
        <radialGradient id="glow">
          <stop stopColor="#ff6a19" stopOpacity=".55" />
          <stop offset="1" stopColor="#fa4700" stopOpacity="0" />
        </radialGradient>
        <pattern
          id="weave"
          width="66"
          height="32"
          patternUnits="userSpaceOnUse"
        >
          <path
            fill="none"
            stroke="#44516b"
            opacity=".35"
            d="M0 16 33 0 66 16 33 32Z"
          />
        </pattern>
        <radialGradient id="fade">
          <stop stopColor="white" />
          <stop offset="1" stopColor="white" stopOpacity="0" />
        </radialGradient>
        <mask id="edge">
          <ellipse cx="280" cy="330" rx="280" ry="163" fill="url(#fade)" />
        </mask>
      </defs>
      <path fill="url(#weave)" mask="url(#edge)" d="M0 0H560V495H0Z" />
      <ellipse
        cx="281"
        cy="235"
        rx="245"
        ry="225"
        fill="url(#glow)"
        opacity=".45"
      />
      {[72, 36, 0].map((dy, i) => (
        <g key={dy} transform={`translate(0 ${dy})`}>
          <path
            fill="#0b101c"
            stroke="#35435b"
            strokeWidth="1.5"
            d="M103 288v23q0 7 10 12l151 72q16 8 32 0l151-72q10-5 10-12v-23Z"
          />
          <path
            fill="url(#metal)"
            stroke={i === 2 ? "#8794ab" : "#475972"}
            strokeWidth="1.5"
            d="M113 277l151-72q16-8 32 0l151 72q20 10 0 20l-151 72q-16 8-32 0l-151-72q-20-10 0-20Z"
          />
          <path
            fill="none"
            stroke={i === 2 ? "#ff7d29" : "#b54b1c"}
            strokeWidth="2"
            d="M107 302l157 75q16 8 32 0l157-75"
          />
          {[0, 1, 2].map((n) => (
            <circle
              key={n}
              r="2.8"
              cx={133 + 11 * n}
              cy={319 + 5.2 * n}
              fill={n === 0 ? "#ffb65a" : "#ff6a1d"}
            />
          ))}
          <path
            d="M368 359l64-31"
            stroke="#42516a"
            strokeWidth="4"
            strokeLinecap="round"
          />
        </g>
      ))}
      <path
        d="M136 287 280 219 424 287 280 355Z"
        stroke="#ff8548"
        fill="url(#glow)"
      />
      <ellipse cx="280" cy="288" rx="156" ry="66" fill="url(#glow)" />
      <g className="rc-float">
        <path
          d="M246 35C310 53 343 119 325 168Q360 151 359 113C434 204 384 303 284 307C193 310 144 218 198 149Q197 177 219 187C203 122 289 109 246 35Z"
          fill="url(#fire)"
          stroke="#ff8c38"
          strokeWidth="3"
        />
        <path
          d="M281 302C211 299 190 227 243 190Q242 213 257 217C248 182 306 157 283 106C344 155 291 208 329 215Q345 203 345 183C387 261 329 303 281 302Z"
          fill="#ffb332"
        />
        <path
          d="M281 302C233 301 225 254 253 233Q255 247 265 248Q264 220 291 196Q286 218 308 232Q329 248 317 277Q308 300 281 302Z"
          fill="#ffed9c"
        />
        <rect
          x="199"
          y="185"
          width="167"
          height="72"
          rx="22"
          fill="#0c1220"
          stroke="#ffdb94"
          strokeWidth="4"
        />
        <path
          d="M251 207l-17 14 17 14m63-28 17 14-17 14m-26-31-11 34"
          fill="none"
          stroke="#fff3d1"
          strokeWidth="7"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      {[
        [180, 104, 5],
        [383, 87, 4],
        [433, 197, 5],
        [140, 201, 4],
        [321, 43, 3],
        [392, 250, 3],
        [128, 246, 2],
        [230, 118, 3],
        [433, 147, 2],
        [204, 55, 2],
      ].map(([x, y, r]) => (
        <rect
          key={x}
          x={x}
          y={y}
          width={r * 1.4}
          height={r * 2.5}
          transform={`rotate(28 ${x} ${y})`}
          rx="2"
          fill="#ff8a2f"
        />
      ))}
    </svg>
  );
}

declare const __SOURCE_REVISION__: string;

export function SourceCode({ sidebar = false }: { sidebar?: boolean }) {
  const revision = typeof __SOURCE_REVISION__ === "undefined" ? "" : __SOURCE_REVISION__;
  const repository = "https://github.com/divijkulkarni/RepoCooked";
  const label = revision ? "Source Code" : "Source Code (upstream)";
  return (
    <a
      className={sidebar ? "nav-item" : undefined}
      href={revision ? repository + "/tree/" + revision : repository}
      title={revision ? "Source for this revision" : "Upstream repository. This build has no published revision configured."}
      aria-label={label}
      referrerPolicy="no-referrer"
    >
      {sidebar && <CodeXml size={17} aria-hidden="true" />}
      <span>{label}</span>
    </a>
  );
}
