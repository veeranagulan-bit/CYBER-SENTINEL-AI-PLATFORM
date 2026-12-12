import React, { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "../hooks/useReducedMotion";

const HERO_VIDEO_URL =
  "https://d8j0ntlcm91z4.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/hf_20260328_065045_c44942da-53c6-4804-b734-f9e07fc22e08.mp4";

export const BackgroundVideo: React.FC = () => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const rafRef = useRef<number | null>(null);
  const replayTimerRef = useRef<number | null>(null);
  const [videoFailed, setVideoFailed] = useState(false);
  const reducedMotion = useReducedMotion();

  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;

    if (reducedMotion) {
      video.style.opacity = "0.55";
      video.pause();
      return;
    }

    let cancelled = false;
    video.style.opacity = "0";

    const updateOpacity = () => {
      if (cancelled || !video) return;
      const duration = video.duration;
      const current = video.currentTime;

      if (Number.isFinite(duration) && duration > 0) {
        let nextOpacity = 1;
        if (current < 0.5) {
          nextOpacity = Math.max(0, Math.min(1, current / 0.5));
        } else if (duration - current < 0.5) {
          nextOpacity = Math.max(0, Math.min(1, (duration - current) / 0.5));
        }
        video.style.opacity = nextOpacity.toFixed(3);
      }

      if (!video.paused && !video.ended) {
        rafRef.current = requestAnimationFrame(updateOpacity);
      }
    };

    const startPlayback = async () => {
      if (cancelled || !video) return;
      try {
        await video.play();
        if (rafRef.current) cancelAnimationFrame(rafRef.current);
        rafRef.current = requestAnimationFrame(updateOpacity);
      } catch {
        // Browser autoplay blocked or network unavailable; gracefully show ambient backdrop
        setVideoFailed(true);
      }
    };

    const handleEnded = () => {
      if (cancelled || !video) return;
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      video.style.opacity = "0";
      replayTimerRef.current = window.setTimeout(() => {
        if (cancelled || !video) return;
        video.currentTime = 0;
        startPlayback();
      }, 100);
    };

    const handlePlaying = () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      rafRef.current = requestAnimationFrame(updateOpacity);
    };

    const handleError = () => {
      setVideoFailed(true);
    };

    video.addEventListener("ended", handleEnded);
    video.addEventListener("playing", handlePlaying);
    video.addEventListener("error", handleError);

    startPlayback();

    return () => {
      cancelled = true;
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      if (replayTimerRef.current) window.clearTimeout(replayTimerRef.current);
      video.removeEventListener("ended", handleEnded);
      video.removeEventListener("playing", handlePlaying);
      video.removeEventListener("error", handleError);
    };
  }, [reducedMotion]);

  return (
    <div className="absolute inset-0 w-full h-full overflow-hidden pointer-events-none z-0">
      {/* Poster / fallback ambient backdrop if video is unavailable or blocked */}
      <div
        className="absolute inset-0 w-full h-full"
        style={{
          background:
            "radial-gradient(circle at 50% 40%, rgba(99, 102, 241, 0.16), rgba(3, 2, 10, 0.98) 70%)",
        }}
      />
      {!videoFailed && (
        <video
          ref={videoRef}
          src={HERO_VIDEO_URL}
          autoPlay
          muted
          playsInline
          preload="auto"
          aria-hidden="true"
          className="absolute inset-0 w-full h-full object-cover"
          style={{ opacity: 0 }}
        />
      )}
    </div>
  );
};
