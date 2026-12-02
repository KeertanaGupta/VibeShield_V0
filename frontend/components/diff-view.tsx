/** Unified diff with line backgrounds: red = removed, green = added. */
export default function DiffView({ diff }: { diff: string }) {
  const lines = diff.split("\n");
  return (
    <div className="max-h-[30rem] overflow-auto rounded-xl border border-line font-mono text-xs leading-6">
      {lines.map((line, i) => {
        const isFile = line.startsWith("diff ") || line.startsWith("index ") || line.startsWith("--- ") || line.startsWith("+++ ");
        const style = isFile
          ? "bg-canvas text-muted font-semibold"
          : line.startsWith("@@")
            ? "bg-sky-50 text-sky-700"
            : line.startsWith("+")
              ? "bg-emerald-50 text-emerald-900"
              : line.startsWith("-")
                ? "bg-red-50 text-red-900"
                : "bg-white text-ink/80";
        const marker = !isFile && (line.startsWith("+") || line.startsWith("-")) ? line[0] : " ";
        const body = !isFile && (line.startsWith("+") || line.startsWith("-")) ? line.slice(1) : line;
        return (
          <div key={i} className={`flex whitespace-pre ${style}`}>
            <span className="w-8 shrink-0 select-none text-center opacity-60">{isFile ? "" : marker}</span>
            <span className="pr-4">{body || " "}</span>
          </div>
        );
      })}
    </div>
  );
}
