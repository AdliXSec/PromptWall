import { useState, type CSSProperties } from "react";
import "./festive.css";

/** Holiday decoration: falling snow. */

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

export function Festive() {
  const [flakes] = useState(() => Array.from({ length: FLAKES }, randomFlake));
  return (
    <div className="festive" aria-hidden="true">
      {flakes.map((style, i) => (
        <i key={i} className="flake" style={style} />
      ))}
    </div>
  );
}
