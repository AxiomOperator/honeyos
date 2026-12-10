'use client';

import React, { useState, useEffect, useRef } from 'react';
import { Play, Pause, SkipForward, RotateCcw } from 'lucide-react';
import clsx from 'clsx';
import { formatDate, revealControlChars } from '@/utils/formatters';
import type { Keystroke, SessionCommand } from '@/lib/api';

interface SessionPlayerProps {
  commands: SessionCommand[] | null;
  keystrokes?: Keystroke[] | null;
  className?: string;
}

/**
 * Join recorded keystrokes into one readable string. Older recordings stored
 * bare strings, current ones store {key, timestamp}; accept both.
 */
export function keystrokesToText(keystrokes: ReadonlyArray<Keystroke | string> | null | undefined): string {
  if (!keystrokes) return '';
  return keystrokes
    .map((k) => (typeof k === 'string' ? k : typeof k?.key === 'string' ? k.key : ''))
    .join('');
}

const SPEEDS = [0.5, 1, 2, 4];

export default function SessionPlayer({
  commands,
  keystrokes,
  className,
}: SessionPlayerProps) {
  const [isPlaying, setIsPlaying] = useState(false);
  const [currentIndex, setCurrentIndex] = useState(-1);
  const [playbackSpeed, setPlaybackSpeed] = useState(1);
  const terminalRef = useRef<HTMLDivElement>(null);

  const commandList = commands || [];
  const atEnd = currentIndex >= commandList.length - 1;
  // Playback stops by itself on the last command; derive that instead of
  // flipping state from inside an effect.
  const playing = isPlaying && !atEnd;

  useEffect(() => {
    if (terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [currentIndex]);

  useEffect(() => {
    if (!playing) return;
    const timer = setTimeout(() => {
      setCurrentIndex((prev) => prev + 1);
    }, 1000 / playbackSpeed);
    return () => clearTimeout(timer);
  }, [playing, currentIndex, playbackSpeed]);

  const handlePlay = () => {
    if (atEnd || currentIndex === -1) {
      setCurrentIndex(0);
    }
    setIsPlaying(true);
  };

  const handlePause = () => {
    setIsPlaying(false);
  };

  const handleSkip = () => {
    setCurrentIndex(commandList.length - 1);
    setIsPlaying(false);
  };

  const handleReset = () => {
    setIsPlaying(false);
    setCurrentIndex(-1);
  };

  const visibleCommands = commandList.slice(0, currentIndex + 1);
  const keystrokeText = keystrokesToText(keystrokes);

  return (
    <div className={clsx('flex flex-col gap-3', className)}>
      {/* Controls */}
      <div className="flex items-center gap-2">
        {playing ? (
          <button
            type="button"
            onClick={handlePause}
            className="btn-secondary flex items-center gap-2 text-sm"
          >
            <Pause className="w-4 h-4" aria-hidden="true" />
            Pause
          </button>
        ) : (
          <button
            type="button"
            onClick={handlePlay}
            className="btn-primary flex items-center gap-2 text-sm"
            disabled={commandList.length === 0}
          >
            <Play className="w-4 h-4" aria-hidden="true" />
            {currentIndex >= 0 && atEnd ? 'Replay' : 'Play'}
          </button>
        )}

        <button
          type="button"
          onClick={handleSkip}
          className="btn-secondary flex items-center gap-2 text-sm"
          disabled={commandList.length === 0}
        >
          <SkipForward className="w-4 h-4" aria-hidden="true" />
          Skip
        </button>

        <button
          type="button"
          onClick={handleReset}
          className="btn-secondary flex items-center gap-2 text-sm"
        >
          <RotateCcw className="w-4 h-4" aria-hidden="true" />
          Reset
        </button>

        <div className="ml-auto flex items-center gap-2" role="group" aria-label="Playback speed">
          <span className="text-xs text-gray-500" aria-hidden="true">Speed:</span>
          {SPEEDS.map((speed) => (
            <button
              type="button"
              key={speed}
              onClick={() => setPlaybackSpeed(speed)}
              aria-pressed={playbackSpeed === speed}
              className={clsx(
                'px-2 py-1 rounded-sm text-xs font-mono transition-colors',
                playbackSpeed === speed
                  ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                  : 'text-gray-500 hover:text-gray-300'
              )}
            >
              {speed}x
            </button>
          ))}
        </div>

        <div className="text-xs text-gray-500 font-mono">
          {currentIndex + 1}/{commandList.length}
        </div>
      </div>

      {/* Terminal. Commands and output are attacker-controlled: control and
          bidi characters are shown as escapes so the replay cannot be made to
          look different from what actually ran. */}
      <div
        ref={terminalRef}
        className="terminal min-h-[300px] max-h-[500px] overflow-auto"
        aria-label="Session replay"
      >
        {commandList.length === 0 ? (
          <div className="text-gray-600 italic">No commands recorded</div>
        ) : currentIndex === -1 ? (
          <div className="text-gray-600 italic">
            Press Play to start session replay...
          </div>
        ) : (
          visibleCommands.map((cmd, idx) => (
            <div key={idx} className="mb-3">
              <div className="flex items-center gap-2 text-gray-500 text-xs mb-1">
                <span>{formatDate(cmd.timestamp, 'HH:mm:ss.SSS')}</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="text-green-500 font-bold select-none">$</span>
                <span className="text-amber-400 whitespace-pre-wrap break-all" data-testid="replay-command">
                  {revealControlChars(cmd.command, { multiline: false })}
                </span>
              </div>
              {cmd.output && (
                <pre className="text-gray-400 text-xs mt-1 ml-4 whitespace-pre-wrap" data-testid="replay-output">
                  {revealControlChars(cmd.output)}
                </pre>
              )}
            </div>
          ))
        )}

        {playing && (
          <div className="flex items-center gap-1 text-green-500 mt-2">
            <span className="font-bold">$</span>
            <span className="w-2 h-4 bg-green-500 animate-pulse" />
          </div>
        )}
      </div>

      {/* Keystrokes */}
      {keystrokeText && (
        <div className="card p-4">
          <h4 className="text-sm font-medium text-gray-400 mb-2">
            Raw Keystrokes
          </h4>
          <div
            className="font-mono text-xs text-gray-500 break-all whitespace-pre-wrap bg-[#0a0a0f] rounded-sm p-3"
            data-testid="raw-keystrokes"
          >
            {revealControlChars(keystrokeText, { multiline: false })}
          </div>
        </div>
      )}
    </div>
  );
}
