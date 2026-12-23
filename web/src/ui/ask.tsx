"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import { type Answer, ask, type Context, STARTERS } from "@/lib/ask";
import { Bars, PageHead } from "@/ui/bits";

type Turn = { id: number; question: string; answer?: Answer; error?: string };

function Reply({ answer, onAsk }: { answer: Answer; onAsk: (question: string) => void }) {
  return (
    <div className="reply">
      <h2>{answer.title}</h2>
      {answer.text.map((text) => <p key={text}>{text}</p>)}
      {answer.bars?.length ? <Bars label={answer.title} rows={answer.bars.map((bar) => ({ key: bar.label, ...bar }))} /> : null}
      {answer.rows?.length ? (
        <ul className="answer-rows">{answer.rows.map((row, at) => <li key={at}><i className="dot" style={{ background: row.color }} /><div>{row.href ? <Link href={row.href}>{row.label}</Link> : <strong>{row.label}</strong>}{row.note ? <p>{row.note}</p> : null}</div></li>)}</ul>
      ) : null}
      {answer.link ? <Link className="button" href={answer.link.href}>{answer.link.label}</Link> : null}
      <ol className="answer-sources" aria-label="Sources">{answer.sources.map((source) => <li key={source.label}>{source.href ? source.href.startsWith("/") ? <Link href={source.href}>{source.label}</Link> : <a href={source.href}>{source.label}</a> : source.label}. {source.detail}</li>)}</ol>
      {answer.next?.length ? <div className="chips">{answer.next.map((next) => <button key={next} type="button" className="chip" onClick={() => onAsk(next)}>{next}</button>)}</div> : null}
    </div>
  );
}

export function AskPage() {
  const asked = useSearchParams().get("q") ?? "";
  const [turns, setTurns] = useState<Turn[]>([]);
  const [value, setValue] = useState("");
  const context = useRef<Context>({});
  const count = useRef(0);
  const last = useRef<HTMLLIElement>(null);
  const send = async (question: string) => {
    const text = question.trim();
    if (!text) return;
    const id = ++count.current;
    setValue("");
    setTurns((old) => [...old, { id, question: text }]);
    try {
      const { answer, context: next } = await ask(text, context.current);
      context.current = next;
      setTurns((old) => old.map((turn) => (turn.id === id ? { ...turn, answer } : turn)));
    } catch (error) {
      setTurns((old) => old.map((turn) => (turn.id === id ? { ...turn, error: error instanceof Error ? error.message : "Could not load the data." } : turn)));
    }
  };
  const started = useRef("");
  useEffect(() => {
    if (!asked || started.current === asked) return;
    started.current = asked;
    queueMicrotask(() => void send(asked));
  });
  useEffect(() => {
    if (turns.length > 1) last.current?.scrollIntoView({ block: "start", behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }, [turns.length]);
  return (
    <>
      <PageHead title="Ask">Answers come from fixed rules over the stored data, with their sources. No AI model writes them, so nothing here is made up.</PageHead>
      <div className="wide ask">
        {turns.length ? <ol className="turns">{turns.map((turn, at) => (
          <li key={turn.id} ref={at === turns.length - 1 ? last : undefined}>
            <p className="question">{turn.question}</p>
            <div aria-live="polite">{turn.answer ? <Reply answer={turn.answer} onAsk={send} /> : turn.error ? <p className="notice">{turn.error}</p> : <p className="loading"><i />Looking it up</p>}</div>
          </li>
        ))}</ol> : <ul className="starters">{STARTERS.map((question) => <li key={question}><button type="button" onClick={() => send(question)}>{question}</button></li>)}</ul>}
        <form className="ask-box" onSubmit={(event) => {
          event.preventDefault();
          void send(value);
        }}>
          <input type="text" aria-label="Your question" placeholder={turns.length ? "Ask a follow-up, such as: which of them are on PyPI?" : "Ask about a server, a library or a CVE number"} value={value} maxLength={300} onChange={(event) => setValue(event.target.value)} />
          <button type="submit" className="button is-primary" disabled={!value.trim()}>Ask</button>
        </form>
      </div>
    </>
  );
}
