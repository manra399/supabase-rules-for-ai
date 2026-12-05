// BEFORE: synthetic fixture. A server-only key read from a variable the build copies into the browser.
import { createClient } from "@supabase/supabase-js";

export const admin = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY,
);
