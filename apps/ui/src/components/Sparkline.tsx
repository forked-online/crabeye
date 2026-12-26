import { sparkPoints } from "../lib/storage";

interface Props {
  values: number[];
  /** Accessible name (the latest value is part of it). */
  label: string;
  width?: number;
  height?: number;
  max?: number;
  className?: string;
}

/** A small SVG line of the last values (0..max); nothing below two points. */
export function Sparkline({ values, label, width = 96, height = 22, max = 100, className = "" }: Props) {
  const points = sparkPoints(values, width, height, max);
  if (!points) return null;
  return (
    <svg className={`spark ${className}`} role="img" aria-label={label} viewBox={`0 0 ${width} ${height}`} width={width} height={height} preserveAspectRatio="none">
      <polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
}
