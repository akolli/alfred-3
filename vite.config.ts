import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    target: 'es2022',
    sourcemap: false,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          zxcvbn: ['zxcvbn'],
        },
      },
    },
  },
  server: {
    port: 5173,
    strictPort: true,
  },
});
