"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback } from "react";

import { type Core, indexOfName, loadCore, loadProfile } from "@/data/store";
import { useData } from "@/data/use-data";
import { EMPTY, search } from "@/lib/filter";
import { review } from "@/lib/review";
import { serverHref, splitName } from "@/lib/words";
import { Loading, PageHead, StateDot, stateLine } from "@/ui/bits";
import { Picker } from "@/ui/picker";
import { VERDICTS } from "@/ui/server";

function Table({ core, picked, remove }: { core: Core; picked: number[]; remove: (i: number) => void }) {
  const { data, error } = useData(picked.join(","), () => Promise.all(picked.map(loadProfile)));
  if (!data) return <Loading error={error} what="their evidence" />;
  const sheets = picked.map((i, at) => review(core, i, data[at]));
  return (
    <div className="scroll compare-wrap">
      <table className="compare">
        <thead><tr><th scope="col"><span className="sr">Evidence</span></th>{picked.map((i) => (
          <th key={i} scope="col"><Link href={serverHref(core.names[i])}>{splitName(core.names[i]).title}</Link><small>by {splitName(core.names[i]).owner}</small><small><StateDot core={core} i={i} />{stateLine(core, i)}</small><button type="button" className="quiet" onClick={() => remove(i)}>Remove</button></th>
        ))}</tr></thead>
        <tbody>{sheets[0].map((row, r) => (
          <tr key={row.key}><th scope="row">{row.label}</th>{sheets.map((sheet, at) => (
            <td key={picked[at]} data-verdict={sheet[r].verdict}><span className="verdict" aria-hidden="true">{VERDICTS[sheet[r].verdict].mark}</span><b>{VERDICTS[sheet[r].verdict].label}</b><p>{sheet[r].detail}</p></td>
          ))}</tr>
        ))}</tbody>
      </table>
    </div>
  );
}

export function ComparePage() {
  const router = useRouter();
  const names = (useSearchParams().get("names") ?? "").split(",").filter(Boolean).slice(0, 4);
  const { data: core, error } = useData("core", loadCore);
  const find = useCallback((q: string) => (core ? search(core, undefined, { ...EMPTY, q }).slice(0, 8).map((i) => ({ key: core.names[i], title: splitName(core.names[i]).title, note: `by ${splitName(core.names[i]).owner}` })) : []), [core]);
  const go = (list: string[]) => router.replace(list.length ? `/compare/?names=${encodeURIComponent(list.join(","))}` : "/compare/", { scroll: false });
  if (!core) return <><PageHead title="Compare servers" /><Loading error={error} /></>;
  const picked = [...new Set(names.map((name) => indexOfName(core, name)).filter((i) => i >= 0))];
  const current = picked.map((i) => core.names[i]);
  return (
    <>
      <PageHead title="Compare servers">Put up to four servers next to each other before you choose one.</PageHead>
      <div className="wide">
        {picked.length < 4 ? <Picker label="Add a server" placeholder={picked.length ? "Add another server" : "Type a server name"} find={find} onPick={(name) => go([...current, name])} empty="No server has that name." /> : null}
        {picked.length ? <Table core={core} picked={picked} remove={(i) => go(current.filter((name) => name !== core.names[i]))} /> : (
          <p className="empty">Add a server, or <button type="button" className="quiet" onClick={() => go(["io.github.oraios/serena", ...search(core, undefined, { ...EMPTY, q: "code", sort: "findings", state: "clear", needs: ["pinned", "repository", "tools"] }).slice(0, 2).map((i) => core.names[i])])}>see an example</button>.</p>
        )}
      </div>
    </>
  );
}
