import React from "react";

const TECHNOLOGIES = [
  "Zeek",
  "Suricata",
  "MongoDB",
  "Python",
  "FastAPI",
  "Scikit-learn",
  "React",
  "Docker",
];

export const LogoMarquee: React.FC = () => {
  const items = [...TECHNOLOGIES, ...TECHNOLOGIES];

  return (
    <div className="relative z-20 w-full max-w-5xl mx-auto pb-10 px-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 border-t border-white/10 pt-6">
        <div className="shrink-0">
          <p className="text-sm font-semibold tracking-wide text-foreground">
            Trusted Security Technology
          </p>
          <p className="text-xs text-muted-foreground mt-1">
            Intelligent protection for modern digital infrastructure.
          </p>
        </div>

        <div
          className="marquee-wrapper relative flex-1 overflow-hidden"
          style={{
            maskImage:
              "linear-gradient(to right, transparent, black 10%, black 90%, transparent)",
            WebkitMaskImage:
              "linear-gradient(to right, transparent, black 10%, black 90%, transparent)",
          }}
        >
          <div className="logo-marquee items-center" style={{ gap: "64px" }}>
            {items.map((name, idx) => (
              <div
                key={`${name}-${idx}`}
                className="inline-flex items-center gap-2.5 shrink-0 select-none"
              >
                <span className="liquid-glass w-6 h-6 rounded-lg inline-flex items-center justify-center text-xs font-semibold text-indigo-300">
                  {name.charAt(0)}
                </span>
                <span className="text-base font-semibold text-foreground whitespace-nowrap">
                  {name}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
