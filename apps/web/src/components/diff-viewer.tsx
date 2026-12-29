/**
 * Safe plain-text unified diff renderer.
 * Renders every line via React text nodes — never uses dangerouslySetInnerHTML.
 */
export function DiffViewer({ diff }: { diff: string }) {
  const lines = diff.replace(/\r\n/g, "\n").split("\n");

  return (
    <div className="overflow-x-auto rounded-md border border-slate-800 bg-[#070b14]">
      <pre className="py-2 font-mono text-xs leading-6">
        {lines.map((line, index) => {
          let rowClass = "text-slate-300";
          let prefixClass = "text-slate-600";

          if (line.startsWith("+++") || line.startsWith("---")) {
            rowClass = "bg-slate-900/90 text-slate-300 font-semibold";
            prefixClass = "text-slate-500";
          } else if (line.startsWith("@@")) {
            rowClass = "bg-sky-950/40 text-sky-300";
            prefixClass = "text-sky-500";
          } else if (line.startsWith("+")) {
            rowClass = "bg-emerald-950/45 text-emerald-200";
            prefixClass = "text-emerald-400";
          } else if (line.startsWith("-")) {
            rowClass = "bg-rose-950/45 text-rose-200";
            prefixClass = "text-rose-400";
          }

          return (
            <div key={index} className={`flex px-3 whitespace-pre ${rowClass}`}>
              <span
                className={`mr-3 w-7 shrink-0 select-none text-right tabular-nums ${prefixClass}`}
              >
                {index + 1}
              </span>
              <span>{line || " "}</span>
            </div>
          );
        })}
      </pre>
    </div>
  );
}
