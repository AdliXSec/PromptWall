import { useState, type CSSProperties } from "react";
import "./festive.css";

/** Holiday decoration: falling snow, and Santa crossing the page every five minutes. */

const KEY = "promptwall.festive.v1";
const FLAKES = 48;

/** 20 December to 2 January, on the visitor's own calendar. */
export function isFestiveSeason(date = new Date()): boolean {
  const month = date.getMonth();
  const day = date.getDate();
  return (month === 11 && day >= 20) || (month === 0 && day <= 2);
}

/** Whether to show the decoration. The visitor's choice is kept in this browser. */
export function useFestive() {
  const [season] = useState(() => isFestiveSeason());
  const [on, setOn] = useState(() => {
    try {
      return window.localStorage.getItem(KEY) !== "off";
    } catch {
      return true;
    }
  });
  const toggle = () => {
    setOn(!on);
    try {
      window.localStorage.setItem(KEY, on ? "off" : "on");
    } catch {
      // storage unavailable: the choice lasts for this page view only
    }
  };
  return { season, on, toggle };
}

function randomFlake(): CSSProperties {
  const size = 3 + Math.random() * 6;
  const fall = 9 + (9 - size) * 1.6 + Math.random() * 5; // small flakes look further away, so they fall slower
  return {
    left: `${Math.random() * 100}%`,
    width: size,
    height: size,
    opacity: 0.35 + size / 16,
    "--fall": `${fall}s`,
    "--sway": `${2.5 + Math.random() * 3}s`,
    "--drift": `${10 + Math.random() * 28}px`,
    "--start": `${-Math.random() * fall}s`, // negative: the snow is already falling when the page opens
  } as CSSProperties;
}

function Reindeer({ x, y, lead = false }: { x: number; y: number; lead?: boolean }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <g stroke="#6f4526" strokeWidth="3.4" strokeLinecap="round" strokeLinejoin="round" fill="none">
        <path className="santa-leg" d="M-13 4 L-20 15 L-29 20" />
        <path className="santa-leg santa-leg-late" d="M-10 5 L-13 17 L-21 25" />
        <path className="santa-leg santa-leg-late" d="M12 5 L22 13 L20 23" />
        <path className="santa-leg" d="M14 3 L27 8 L31 17" />
      </g>
      <path d="M-18 -4 L-25 -10 L-21 0 Z" fill="#f3e3cd" />
      <path d="M-19 0 C-19 -9 -8 -10 2 -8 C9 -8 12 -13 16 -22 L25 -18 C23 -9 21 7 11 8 C2 9 -4 6 -11 7 C-16 7 -19 5 -19 0 Z" fill="#8f5c34" />
      <path d="M-11 7 C-4 6 2 9 11 8 C7 3 -4 2 -11 7 Z" fill="#c99a6b" />
      <g stroke="#5b3a20" strokeWidth="2.2" strokeLinecap="round" fill="none">
        <path d="M18 -28 C14 -34 13 -39 14 -45 M15 -36 L8 -40 M14 -41 L19 -46" />
        <path d="M22 -29 C21 -35 23 -40 27 -44 M21 -36 L28 -37" />
      </g>
      <path d="M15 -26 L6 -28 L13 -21 Z" fill="#8f5c34" />
      <path d="M14 -23 C14 -30 22 -31 27 -27 L37 -21 C39 -18 37 -15 33 -15 L22 -15 C17 -15 14 -18 14 -23 Z" fill="#a0693d" />
      <circle cx="25" cy="-23" r="1.5" fill="#1c1209" />
      {lead && <circle className="santa-nose" cx="37" cy="-19" r="6.5" fill="#ff4a3d" opacity=".35" />}
      <circle cx="37" cy="-19" r={lead ? 3.4 : 2.1} fill={lead ? "#ff3b30" : "#2b1a0e"} />
      <path d="M12 -13 L23 -8" stroke="#d8342b" strokeWidth="3.6" strokeLinecap="round" />
      <circle cx="19" cy="-6.5" r="2.4" fill="#f5c542" />
    </g>
  );
}

function Santa() {
  return (
    <svg className="santa" viewBox="0 0 440 130" fill="none">
      {/* harness, behind the animals */}
      <path d="M134 78 L402 60" stroke="#7a4a24" strokeWidth="2" />
      <path d="M112 62 C160 74 176 52 206 54 C246 60 262 46 292 48 C328 54 342 40 380 42" stroke="#c8963a" strokeWidth="1.8" />

      {/* sack and presents */}
      <path d="M24 60 C14 40 24 18 42 16 L38 8 L54 9 L50 17 C70 22 76 44 66 62 Z" fill="#a8743f" />
      <path d="M40 17 L52 17" stroke="#f5c542" strokeWidth="3" strokeLinecap="round" />
      <rect x="54" y="30" width="17" height="24" rx="2" fill="#2f8f5b" transform="rotate(10 62 42)" />
      <path d="M64 30 L60 55 M54 39 L71 42" stroke="#f8f3e6" strokeWidth="2.6" />

      {/* Santa */}
      <path d="M76 74 C74 52 82 40 94 40 C107 40 114 54 113 74 Z" fill="#d8342b" />
      <path d="M76 66 L113 66" stroke="#2a1a12" strokeWidth="4.5" />
      <rect x="92" y="62.5" width="8" height="7" rx="1.5" stroke="#f5c542" strokeWidth="2" />
      <path d="M100 50 L116 60" stroke="#c22a22" strokeWidth="9" strokeLinecap="round" />
      <circle cx="118" cy="61" r="4.6" fill="#2a1a12" />
      <g className="santa-wave">
        <path d="M84 50 L73 32" stroke="#e24239" strokeWidth="9" strokeLinecap="round" />
        <path d="M75 35 L72 30" stroke="#fff" strokeWidth="10" />
        <circle cx="70.5" cy="25" r="5" fill="#2a1a12" />
      </g>
      <circle cx="97" cy="30" r="10.5" fill="#f4c9a5" />
      <path d="M86 31 C86 48 96 53 104 49 C111 46 111 37 108 33 C104 37 98 34 95 30 C92 27 87 27 86 31 Z" fill="#fff" />
      <circle cx="102" cy="27" r="1.5" fill="#2a1a12" />
      <circle cx="107.5" cy="30.5" r="2.5" fill="#ee9d80" />
      <path d="M86 23 C87 9 97 5 107 20 Z" fill="#d8342b" />
      <path d="M90 13 C82 10 77 14 76 22 L84 21 Z" fill="#d8342b" />
      <circle cx="76" cy="23" r="4" fill="#fff" />
      <path d="M86 23 L108 21" stroke="#fff" strokeWidth="6" strokeLinecap="round" />

      {/* sleigh */}
      <path d="M46 98 L42 112 M108 98 L112 112" stroke="#d9a62e" strokeWidth="4" />
      <path d="M22 112 L132 112 C148 112 152 98 143 93" stroke="#f0c040" strokeWidth="4.5" strokeLinecap="round" />
      <path d="M12 46 C4 48 6 58 13 58 C20 74 20 99 46 100 L108 100 C130 100 142 86 144 68 C145 57 133 55 132 64 C130 72 122 74 112 74 L58 74 C40 74 36 46 12 46 Z" fill="#b3261e" />
      <path d="M12 46 C36 46 40 74 58 74 L112 74 C122 74 130 72 132 64" stroke="#f0c040" strokeWidth="3.5" strokeLinecap="round" />
      <path d="M36 86 C52 94 60 82 74 88 C88 94 96 82 118 87" stroke="#f0c040" strokeWidth="2.2" strokeLinecap="round" opacity=".8" />

      <Reindeer x={212} y={76} />
      <Reindeer x={298} y={70} />
      <Reindeer x={384} y={64} lead />
    </svg>
  );
}

export function Festive() {
  const [flakes] = useState(() => Array.from({ length: FLAKES }, randomFlake));
  return (
    <div className="festive" aria-hidden="true">
      {flakes.map((style, i) => (
        <i key={i} className="flake" style={style} />
      ))}
      <div className="santa-flight">
        <Santa />
      </div>
    </div>
  );
}
