import { session } from "../../lib/auth";

export function POST() {
  return new Response(null, {
    status: 303,
    headers: { location: "/", "set-cookie": session.destroy() },
  });
}
