// Frontend rule tests.
export function Note({ note }) {
  // ruleid: vibeshield.react.dangerously-set-inner-html
  return <div className="body" dangerouslySetInnerHTML={{ __html: note.body }} />;
}

export function Safe() {
  // ok: vibeshield.react.dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: "<b>static</b>" }} />;
}

export function Clean({ note }) {
  // ok: vibeshield.react.dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(note.body) }} />;
}

export function login(token) {
  // ruleid: vibeshield.frontend.token-in-localstorage
  localStorage.setItem("authToken", token);
  // ok: vibeshield.frontend.token-in-localstorage
  localStorage.setItem("theme", "dark");
}

// ruleid: vibeshield.frontend.secret-in-public-env
const key = import.meta.env.VITE_STRIPE_SECRET_KEY;
// ok: vibeshield.frontend.secret-in-public-env
const url = import.meta.env.VITE_API_URL;
