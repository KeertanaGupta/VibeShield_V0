import type { NextConfig } from "next";

// Django lives behind the same origin: the browser calls /api/*, Next.js proxies it to the
// backend container, so the session cookie and CSRF token stay first-party (D-006).
const backendUrl = process.env.BACKEND_INTERNAL_URL ?? "http://backend:8000";

const nextConfig: NextConfig = {
  // The dashboard is client-rendered and polls the API (Feature 15), so Cache Components /
  // partial prefetching (server prerendering) bring nothing here and are left off (D-036).
  // Django URLs end with "/"; keep them that way instead of Next.js stripping the slash.
  trailingSlash: true,
  async rewrites() {
    return [{ source: "/api/:path*/", destination: `${backendUrl}/api/:path*/` }];
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
