export default function DiffView({ diff }: { diff: string }) {
  return (
    <pre className="max-h-[28rem] overflow-auto rounded-md bg-zinc-950 p-3 text-xs leading-5 text-zinc-200">
      {diff.split("\n").map((line, i) => {
        const color = line.startsWith("+") && !line.startsWith("+++")
          ? "text-emerald-400"
          : line.startsWith("-") && !line.startsWith("---")
            ? "text-red-400"
            : line.startsWith("@@")
              ? "text-sky-400"
              : line.startsWith("diff") || line.startsWith("index")
                ? "text-zinc-500"
                : "";
        return (
          <div key={i} className={color}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
}
