import { useEffect, useState } from "react";
import { preview } from "./format.js";

export default function App() {
  const [token, setToken] = useState(null);
  const [notes, setNotes] = useState([]);
  const [selected, setSelected] = useState(null);

  async function login(event) {
    event.preventDefault();
    const form = new FormData(event.target);
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: form.get("username"), password: form.get("password") }),
    });
    if (res.ok) setToken((await res.json()).token);
  }

  useEffect(() => {
    if (!token) return;
    fetch("/api/notes", { headers: { authorization: `Bearer ${token}` } })
      .then((r) => r.json())
      .then(setNotes);
  }, [token]);

  if (!token) {
    return (
      <form onSubmit={login}>
        <input name="username" placeholder="username" />
        <input name="password" type="password" placeholder="password" />
        <button>Log in</button>
      </form>
    );
  }

  return (
    <main>
      <ul>
        {notes.map((note) => (
          <li key={note.id} onClick={() => setSelected(note)}>
            {note.title}: {preview(note.body)}
          </li>
        ))}
      </ul>
      {/* VULN-2 (XSS): the note body is injected as raw HTML. */}
      {selected && <div className="note-body" dangerouslySetInnerHTML={{ __html: selected.body }} />}
    </main>
  );
}
