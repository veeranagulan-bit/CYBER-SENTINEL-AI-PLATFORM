import React from "react";
import { ArrowRight } from "lucide-react";

interface LiquidGlassButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "subtle";
  size?: "sm" | "md" | "lg";
  withArrow?: boolean;
  children: React.ReactNode;
}

export const LiquidGlassButton: React.FC<LiquidGlassButtonProps> = ({
  variant = "primary",
  size = "md",
  withArrow = false,
  className = "",
  children,
  ...rest
}) => {
  const sizeClasses = {
    sm: "px-4 py-2 text-sm",
    md: "px-6 py-3 text-sm md:text-base",
    lg: "px-7 py-3.5 text-base",
  }[size];

  const variantClasses = {
    primary:
      "liquid-glass bg-indigo-500/20 hover:bg-indigo-500/30 text-white shadow-[0_0_30px_-10px_rgba(99,102,241,0.55)]",
    secondary:
      "liquid-glass bg-white/[0.03] hover:bg-white/[0.08] text-foreground",
    subtle:
      "liquid-glass bg-white/[0.01] hover:bg-white/[0.05] text-hero-sub",
  }[variant];

  return (
    <button
      {...rest}
      className={`group relative inline-flex items-center justify-center gap-2 rounded-full font-medium transition-all duration-300 hover:scale-[1.02] active:scale-[0.99] focus:outline-none focus-visible:ring-2 focus-visible:ring-primary/70 disabled:opacity-50 disabled:cursor-not-allowed ${sizeClasses} ${variantClasses} ${className}`}
    >
      <span className="relative z-10 inline-flex items-center gap-2">
        {children}
        {withArrow && (
          <ArrowRight className="w-4 h-4 transition-transform duration-300 group-hover:translate-x-1" />
        )}
      </span>
    </button>
  );
};
