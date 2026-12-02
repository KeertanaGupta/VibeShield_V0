import { Pool } from "pg";

// DATABASE_URL is provided by docker compose (or by the VibeShield sandbox).
export const pool = new Pool({ connectionString: process.env.DATABASE_URL });
