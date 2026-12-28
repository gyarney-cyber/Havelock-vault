let context: AudioContext | null = null;

const audio = (): AudioContext | null => {
  const AudioCtx = window.AudioContext;
  if (!AudioCtx) return null;
  context ??= new AudioCtx();
  if (context.state === "suspended") void context.resume();
  return context;
};

export const playKey = (): void => {
  const ctx = audio();
  if (!ctx) return;
  const now = ctx.currentTime;
  const noise = ctx.createOscillator();
  const gain = ctx.createGain();
  noise.type = "triangle";
  noise.frequency.setValueAtTime(180, now);
  noise.frequency.exponentialRampToValueAtTime(90, now + 0.03);
  gain.gain.setValueAtTime(0.0001, now);
  gain.gain.exponentialRampToValueAtTime(0.05, now + 0.004);
  gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.035);
  noise.connect(gain);
  gain.connect(ctx.destination);
  noise.start(now);
  noise.stop(now + 0.04);
};

const strike = (ctx: AudioContext, offset: number): void => {
  const start = ctx.currentTime + offset;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();
  osc.type = "square";
  osc.frequency.setValueAtTime(1600, start);
  osc.frequency.exponentialRampToValueAtTime(140, start + 0.028);
  gain.gain.setValueAtTime(0.0001, start);
  gain.gain.exponentialRampToValueAtTime(0.06, start + 0.003);
  gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.045);
  osc.connect(gain);
  gain.connect(ctx.destination);
  osc.start(start);
  osc.stop(start + 0.05);
};

const slide = (ctx: AudioContext, offset: number, from: number, to: number, duration: number, level: number): void => {
  const start = ctx.currentTime + offset;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();
  osc.type = "sine";
  osc.frequency.setValueAtTime(from, start);
  osc.frequency.exponentialRampToValueAtTime(to, start + duration);
  gain.gain.setValueAtTime(0.0001, start);
  gain.gain.exponentialRampToValueAtTime(level, start + 0.02);
  gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);
  osc.connect(gain);
  gain.connect(ctx.destination);
  osc.start(start);
  osc.stop(start + duration);
};

export const playOpen = (): void => {
  const ctx = audio();
  if (!ctx) return;
  slide(ctx, 0, 420, 180, 0.22, 0.08);
  strike(ctx, 0.16);
};

export const playClose = (): void => {
  const ctx = audio();
  if (!ctx) return;
  strike(ctx, 0);
  slide(ctx, 0.04, 160, 70, 0.2, 0.09);
};

export const playUnlock = (): void => {
  const ctx = audio();
  if (!ctx) return;
  [0, 0.09, 0.16, 0.27, 0.35].forEach((offset) => strike(ctx, offset));
  const start = ctx.currentTime + 0.48;
  const bell = ctx.createOscillator();
  const gain = ctx.createGain();
  bell.type = "sine";
  bell.frequency.value = 1880;
  gain.gain.setValueAtTime(0.0001, start);
  gain.gain.exponentialRampToValueAtTime(0.05, start + 0.01);
  gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.18);
  bell.connect(gain);
  gain.connect(ctx.destination);
  bell.start(start);
  bell.stop(start + 0.2);
};
