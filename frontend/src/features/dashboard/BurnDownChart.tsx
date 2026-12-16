import { useState } from 'react'
import type { components } from '@/api/schema'
import { toNumber } from '@/lib/format'

type BurnDownTrendPoint = components['schemas']['BurnDownTrendPoint']

export function BurnDownChart({ points }: { points: BurnDownTrendPoint[] }) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null)

  if (points.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center text-xs text-muted-foreground">
        No trend data available yet.
      </div>
    )
  }

  const parsed = points.map((p) => ({
    date: p.date,
    total: toNumber(p.openTotal),
    critical: toNumber(p.openCritical),
    high: toNumber(p.openHigh),
    medium: toNumber(p.openMedium),
    low: toNumber(p.openLow),
    added: toNumber(p.newFindings),
    resolved: toNumber(p.resolvedFindings),
  }))

  const width = 640
  const height = 210
  const padLeft = 38
  const padRight = 14
  const padTop = 14
  const padBottom = 26
  const plotW = width - padLeft - padRight
  const plotH = height - padTop - padBottom

  const maxY = Math.max(4, ...parsed.map((d) => d.total))
  const stepX = parsed.length > 1 ? plotW / (parsed.length - 1) : plotW

  const xAt = (i: number) => padLeft + (parsed.length > 1 ? i * stepX : plotW / 2)
  const yAt = (v: number) => padTop + plotH - (v / maxY) * plotH

  // Stacked layers from bottom to top: Critical -> High -> Medium -> Low/Total
  const layers = [
    {
      key: 'low',
      label: 'Total / Low',
      fill: 'rgba(14, 165, 233, 0.18)',
      stroke: '#0284c7',
      top: (d: (typeof parsed)[number]) => d.total,
      bottom: (d: (typeof parsed)[number]) => d.critical + d.high + d.medium,
    },
    {
      key: 'medium',
      label: 'Medium',
      fill: 'rgba(245, 158, 11, 0.25)',
      stroke: '#d97706',
      top: (d: (typeof parsed)[number]) => d.critical + d.high + d.medium,
      bottom: (d: (typeof parsed)[number]) => d.critical + d.high,
    },
    {
      key: 'high',
      label: 'High',
      fill: 'rgba(249, 115, 22, 0.30)',
      stroke: '#ea580c',
      top: (d: (typeof parsed)[number]) => d.critical + d.high,
      bottom: (d: (typeof parsed)[number]) => d.critical,
    },
    {
      key: 'critical',
      label: 'Critical',
      fill: 'rgba(239, 68, 68, 0.35)',
      stroke: '#dc2626',
      top: (d: (typeof parsed)[number]) => d.critical,
      bottom: () => 0,
    },
  ]

  const buildAreaPath = (
    topFn: (d: (typeof parsed)[number]) => number,
    bottomFn: (d: (typeof parsed)[number]) => number,
  ) => {
    const topPts = parsed.map((d, i) => `${xAt(i).toFixed(1)},${yAt(topFn(d)).toFixed(1)}`)
    const botPts = parsed
      .map((d, i) => `${xAt(i).toFixed(1)},${yAt(bottomFn(d)).toFixed(1)}`)
      .reverse()
    return `M ${topPts.join(' L ')} L ${botPts.join(' L ')} Z`
  }

  const totalLinePath = parsed
    .map((d, i) => `${i === 0 ? 'M' : 'L'} ${xAt(i).toFixed(1)},${yAt(d.total).toFixed(1)}`)
    .join(' ')

  const yTicks = [0, Math.round(maxY * 0.5), maxY]
  const labelIndices = Array.from(
    new Set([0, Math.floor(parsed.length / 2), parsed.length - 1]),
  )

  const hovered = hoverIndex !== null ? parsed[hoverIndex] : null

  return (
    <div className="space-y-3">
      <div className="relative">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-52 w-full select-none overflow-visible"
          role="img"
          aria-label="Open findings burn-down trend"
          onMouseLeave={() => setHoverIndex(null)}
        >
          {/* Horizontal grid lines */}
          {yTicks.map((tick) => {
            const y = yAt(tick)
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="currentColor"
                  strokeOpacity="0.1"
                  strokeDasharray="3 3"
                />
                <text
                  x={padLeft - 6}
                  y={y + 3}
                  textAnchor="end"
                  className="fill-muted-foreground text-[10px]"
                >
                  {tick}
                </text>
              </g>
            )
          })}

          {/* Stacked severity areas */}
          {layers.map((layer) => (
            <path
              key={layer.key}
              d={buildAreaPath(layer.top, layer.bottom)}
              fill={layer.fill}
              stroke="none"
            />
          ))}

          {/* Top total line */}
          <path
            d={totalLinePath}
            fill="none"
            stroke="#0f172a"
            strokeWidth="1.75"
            strokeLinejoin="round"
          />

          {/* X-axis date labels */}
          {labelIndices.map((idx) => (
            <text
              key={idx}
              x={xAt(idx)}
              y={height - 6}
              textAnchor={idx === 0 ? 'start' : idx === parsed.length - 1 ? 'end' : 'middle'}
              className="fill-muted-foreground text-[10px]"
            >
              {parsed[idx].date.slice(5)}
            </text>
          ))}

          {/* Hover vertical guideline + point */}
          {hoverIndex !== null && hovered && (
            <g>
              <line
                x1={xAt(hoverIndex)}
                y1={padTop}
                x2={xAt(hoverIndex)}
                y2={padTop + plotH}
                stroke="#0f172a"
                strokeOpacity="0.35"
                strokeDasharray="2 2"
              />
              <circle
                cx={xAt(hoverIndex)}
                cy={yAt(hovered.total)}
                r="4"
                fill="#0f172a"
                stroke="#ffffff"
                strokeWidth="1.5"
              />
            </g>
          )}

          {/* Invisible hover hit targets */}
          {parsed.map((d, i) => {
            const sliceW = parsed.length > 1 ? stepX : plotW
            const rectX = Math.max(padLeft, xAt(i) - sliceW / 2)
            return (
              <rect
                key={d.date}
                x={rectX}
                y={padTop}
                width={sliceW}
                height={plotH}
                fill="transparent"
                onMouseEnter={() => setHoverIndex(i)}
              />
            )
          })}
        </svg>

        {/* Floating hover readout */}
        {hovered && (
          <div className="pointer-events-none absolute right-2 top-1 rounded-md border bg-card/95 px-2.5 py-1.5 text-[11px] shadow-sm backdrop-blur-xs">
            <p className="font-mono font-semibold text-foreground">{hovered.date}</p>
            <p className="text-muted-foreground">
              Open: <strong className="text-foreground">{hovered.total}</strong> ({hovered.critical}{' '}
              C / {hovered.high} H / {hovered.medium} M / {hovered.low} L)
            </p>
            {(hovered.added > 0 || hovered.resolved > 0) && (
              <p className="text-muted-foreground">
                <span className="text-destructive">+{hovered.added} new</span> ·{' '}
                <span className="text-emerald-700">-{hovered.resolved} resolved</span>
              </p>
            )}
          </div>
        )}
      </div>

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-4 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-xs bg-red-500/70" />
          Critical
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-xs bg-orange-500/70" />
          High
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-xs bg-amber-500/70" />
          Medium
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-xs bg-sky-500/60" />
          Low / Other
        </span>
      </div>
    </div>
  )
}
