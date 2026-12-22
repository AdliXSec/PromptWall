/** @type {import('tailwindcss').Config} */
const v = (name) => `var(--pw-${name})`;

export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        // Theme tokens (see src/index.css). Opacity modifiers do not apply to these.
        pw: {
          bg: v("bg"),
          text: v("text"),
          muted: v("muted"),
          faint: v("faint"),
          line: v("line"),
          line2: v("line-2"),
          well: v("well"),
          glass: v("glass"),
          glass2: v("glass-2"),
          glass3: v("glass-3"),
          float: v("float"),
          pill: v("pill"),
          onpill: v("on-pill"),
          primary: v("primary"),
          psoft: v("primary-soft"),
          ok: v("ok"),
          oksoft: v("ok-soft"),
          warn: v("warn"),
          warnsoft: v("warn-soft"),
          bad: v("bad"),
          badsoft: v("bad-soft"),
          info: v("info"),
          infosoft: v("info-soft"),
          c1: v("c1"),
          c2: v("c2"),
          c3: v("c3"),
          c4: v("c4"),
          c5: v("c5"),
          mint: v("mint"),
          coral: v("coral"),
        },
      },
    },
  },
  plugins: [],
};
