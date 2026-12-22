import { ArrowRight, Building2, KeyRound, ScanSearch } from "lucide-react";
import { motion } from "motion/react";
import { KeySignIn } from "./SignIn";
import { CALM, EXPO, RiseTitle } from "./ui";

function ConnectForm({ hosted, rejected }: { hosted: boolean; rejected: boolean }) {
  return (
    <motion.div className="pane grid gap-3 p-5" initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.6, ease: CALM, delay: 0.3 }}>
      <span className="flex items-center gap-2.5">
        <span className="grid h-10 w-10 place-items-center rounded-[13px] bg-pw-well">
          <KeyRound size={18} aria-hidden="true" />
        </span>
        <b className="text-[17px] font-semibold">{hosted ? "I have a key" : "Enter the admin key"}</b>
      </span>
      <KeySignIn hosted={hosted} rejected={rejected} />
    </motion.div>
  );
}

/** Shown instead of a page when this browser has no working admin key for the server. */
export function Welcome({ hosted, signup, playground, rejected }: { hosted: boolean; signup: boolean; playground: boolean; rejected: boolean }) {
  const options = [
    playground && { href: "#/try", icon: ScanSearch, title: "Try it now", text: "Paste a prompt and see what PromptWall catches. No account, nothing stored.", tile: "tile-sky" },
    signup && { href: "#/signup", icon: Building2, title: "Create a free workspace", text: "Your own keys, policy and audit log. Protect your chatbot in minutes.", tile: "tile-mint" },
  ].filter(Boolean) as Array<{ href: string; icon: typeof ScanSearch; title: string; text: string; tile: string }>;

  return (
    <div className="mx-auto max-w-5xl py-6">
      <RiseTitle text={hosted ? "Firewall for your AI chatbot" : "Connect this console"} />
      <motion.p className="mt-3 max-w-2xl text-[15px] text-pw-muted" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.7, ease: EXPO, delay: 0.2 }}>
        {hosted
          ? "PromptWall sits between your app and the LLM. It blocks prompt injection, jailbreaks and smuggled commands, redacts personal data, and stops answers that leak your system prompt."
          : "The dashboard, audit log, threat memory, policy and evaluation are protected by the server's admin key."}
      </motion.p>
      <div className={`mt-8 grid gap-4 ${options.length ? "md:grid-cols-2 xl:grid-cols-3" : "max-w-xl"}`}>
        {options.map((o, i) => (
          <motion.a
            key={o.href}
            href={o.href}
            className={`tile ${o.tile} group flex flex-col gap-3 p-5`}
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, ease: CALM, delay: 0.3 + i * 0.08 }}
            whileHover={{ y: -4 }}
          >
            <span className="grid h-11 w-11 place-items-center rounded-[14px] bg-pw-well">
              <o.icon size={20} aria-hidden="true" />
            </span>
            <b className="text-[17px] font-semibold">{o.title}</b>
            <span className="text-[13px] text-pw-muted">{o.text}</span>
            <span className="mt-auto inline-flex items-center gap-1.5 pt-2 text-[13px] font-semibold">
              Continue <ArrowRight size={15} className="transition-transform group-hover:translate-x-1" aria-hidden="true" />
            </span>
          </motion.a>
        ))}
        <ConnectForm hosted={hosted} rejected={rejected} />
      </div>
    </div>
  );
}
