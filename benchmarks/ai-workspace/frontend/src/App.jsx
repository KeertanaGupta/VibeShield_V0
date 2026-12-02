import { useEffect, useState } from "react";

export default function App() {
  const [prompts, setPrompts] = useState([]);
  const [token] = useState(() => sessionStorage.getItem("token") || "");

  useEffect(() => {
    if (!token) return;
    fetch("/api/prompts", { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => (r.ok ? r.json() : []))
      .then(setPrompts);
  }, [token]);

  return (
    <main>
      <h1>AI Workspace</h1>
      <ul>
        {prompts.map((p) => (
          <li key={p.id}>
            <strong>{p.title}</strong>: {p.body}
          </li>
        ))}
      </ul>
    </main>
  );
}
