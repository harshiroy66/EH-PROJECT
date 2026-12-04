/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        telecom: {
          dark: '#0B132B',       // Deep Navy
          card: '#1C2541',       // Navy slate card
          accent: '#3A506B',     // Secondary Navy
          primary: '#2563EB',    // Bright Blue
          secondary: '#0284C7',  // Cyan Blue
          success: '#10B981',    // Green
          warning: '#F59E0B',    // Amber
          danger: '#EF4444',     // Red
          light: '#F8FAFC',      // Off-white/slate-50
          border: '#E2E8F0',     // Slate-200
        }
      }
    },
  },
  plugins: [],
}
