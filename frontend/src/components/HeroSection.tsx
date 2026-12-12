import React from "react";
import { motion } from "framer-motion";
import { Play } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { useReducedMotion } from "../hooks/useReducedMotion";
import { LiquidGlassButton } from "./LiquidGlassButton";
import { NetworkAnimation } from "./NetworkAnimation";

const HEADLINE_WORDS = [
  { text: "Secure", highlight: false },
  { text: "Your", highlight: false },
  { text: "Digital", highlight: true },
  { text: "World", highlight: true },
];

export const HeroSection: React.FC = () => {
  const { user } = useAuth();
  const { setDemoMode } = useMode();
  const navigate = useNavigate();
  const reducedMotion = useReducedMotion();

  const handleExplore = () => {
    if (user) {
      setDemoMode(false);
      navigate("/dashboard");
    } else {
      const el = document.getElementById("features");
      if (el) {
        el.scrollIntoView({ behavior: "smooth" });
      } else {
        navigate("/login");
      }
    }
  };

  const handleViewDemo = () => {
    setDemoMode(true);
    navigate("/dashboard");
  };

  return (
    <div className="relative w-full max-w-7xl mx-auto px-6 md:px-10 py-10 md:py-16">
      {/* Unclipped Blurred Shape behind hero content */}
      <div className="hero-blur" aria-hidden="true" />

      <div className="relative z-10 grid grid-cols-1 xl:grid-cols-12 gap-10 xl:gap-8 items-center">
        {/* Left/Main Hero Copy */}
        <div className="xl:col-span-7 text-left">
          {/* Status Indicator */}
          <motion.div
            initial={reducedMotion ? false : { opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45 }}
            className="inline-flex items-center gap-2.5 liquid-glass rounded-full px-4 py-1.5 mb-7"
          >
            <span className="relative flex h-2.5 w-2.5">
              {!reducedMotion && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              )}
              <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-500" />
            </span>
            <span className="text-[11px] sm:text-xs font-semibold tracking-[0.18em] text-emerald-300 uppercase">
              AI SECURITY ENGINE ACTIVE
            </span>
          </motion.div>

          {/* General Sans Large Display Headline */}
          <h1
            className="font-heading font-normal text-foreground"
            style={{
              fontSize: "clamp(3.1rem, 8.2vw, 8.25rem)",
              lineHeight: 1.02,
              letterSpacing: "-0.04em",
            }}
          >
            {HEADLINE_WORDS.map((word, index) => (
              <motion.span
                key={word.text}
                initial={
                  reducedMotion
                    ? false
                    : { opacity: 0, y: 24, filter: "blur(8px)" }
                }
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{
                  duration: 0.65,
                  delay: reducedMotion ? 0 : 0.1 + index * 0.1,
                  ease: [0.22, 1, 0.36, 1],
                }}
                className={`inline-block mr-[0.22em] ${
                  word.highlight ? "hero-gradient-text" : "text-foreground"
                }`}
              >
                {word.text}
              </motion.span>
            ))}
          </h1>

          {/* Subtitle */}
          <motion.p
            initial={reducedMotion ? false : { opacity: 0, y: 14 }}
            animate={{ opacity: 0.8, y: 0 }}
            transition={{ duration: 0.6, delay: reducedMotion ? 0 : 0.48 }}
            className="mt-4 text-hero-sub text-[18px] leading-[1.8] max-w-[650px]"
          >
            Detect threats. Understand risks. Protect your network with AI-powered
            real-time intelligence.
          </motion.p>

          {/* CTA Buttons */}
          <motion.div
            initial={reducedMotion ? false : { opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: reducedMotion ? 0 : 0.6 }}
            className="mt-8 flex flex-col sm:flex-row items-stretch sm:items-center gap-4"
          >
            <LiquidGlassButton
              variant="primary"
              size="lg"
              withArrow
              onClick={handleExplore}
              className="w-full sm:w-auto"
            >
              Explore Security Platform
            </LiquidGlassButton>

            <LiquidGlassButton
              variant="secondary"
              size="lg"
              onClick={handleViewDemo}
              className="w-full sm:w-auto"
            >
              <Play className="w-4 h-4 text-amber-300" />
              View Live Demo
            </LiquidGlassButton>
          </motion.div>
        </div>

        {/* Right: Interactive Cybersecurity Network Visualization */}
        <motion.div
          initial={reducedMotion ? false : { opacity: 0, scale: 0.96 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.75, delay: reducedMotion ? 0 : 0.3 }}
          className="xl:col-span-5"
        >
          <NetworkAnimation />
        </motion.div>
      </div>
    </div>
  );
};
