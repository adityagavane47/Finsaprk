/**
 * KillChainBar.tsx — 4-stage kill chain progress indicator
 */

interface Props {
  stage: number;  // 0–4
}

const STAGES = ["RECON", "ACCESS", "LATERAL", "EXFIL"] as const;

const STAGE_COLOR = [
  "border-slate-600 text-slate-600",      // inactive
  "border-yellow-500 text-yellow-400 bg-yellow-500/10",   // current
  "border-red-500 text-red-400 bg-red-500/10",            // completed
];

export default function KillChainBar({ stage }: Props) {
  return (
    <div className="bg-gray-950 border border-slate-800 rounded-xl p-3">
      <div className="font-mono text-[9px] text-slate-500 tracking-widest mb-2">KILL CHAIN STAGE</div>
      <div className="flex gap-1">
        {STAGES.map((label, i) => {
          const stageNum = i + 1;
          const state = stageNum < stage ? 2 : stageNum === stage ? 1 : 0;
          return (
            <div key={label} className="flex-1 flex flex-col items-center gap-1">
              <div className={`w-full border rounded text-center font-mono text-[9px] py-1 font-bold transition-all ${STAGE_COLOR[state]}`}>
                {stageNum}
              </div>
              <span className={`font-mono text-[8px] tracking-wider ${state > 0 ? "text-red-400" : "text-slate-600"}`}>
                {label}
              </span>
            </div>
          );
        })}
      </div>
      {/* Connector line */}
      <div className="relative mt-1 h-0.5 bg-slate-800 rounded mx-2">
        <div
          className="absolute left-0 top-0 h-full bg-gradient-to-r from-yellow-500 to-red-500 rounded transition-all duration-500"
          style={{ width: `${Math.max(0, ((stage - 1) / 3) * 100)}%` }}
        />
      </div>
    </div>
  );
}
