/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#070B14",
          900: "#0B1120",
          850: "#0F172A",
          800: "#111B2E",
          750: "#162238",
          700: "#1E293B",
        },
        accent: {
          blue: "#3B82F6",
          indigo: "#6366F1",
          violet: "#7C3AED",
        },
      },
      fontFamily: {
        sans: ["Geist Variable", "ui-sans-serif", "system-ui", "-apple-system", "sans-serif"],
        mono: ["Geist Mono Variable", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
