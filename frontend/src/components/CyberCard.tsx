import React from "react";

interface CyberCardProps {
  children: React.ReactNode;
  className?: string;
  critical?: boolean;
  onClick?: () => void;
}

export const CyberCard: React.FC<CyberCardProps> = ({
  children,
  className = "",
  critical = false,
  onClick,
}) => {
  return (
    <div
      onClick={onClick}
      className={`cyber-card p-5 ${critical ? "critical-pulse-border" : ""} ${
        onClick ? "cursor-pointer" : ""
      } ${className}`}
    >
      {children}
    </div>
  );
};
