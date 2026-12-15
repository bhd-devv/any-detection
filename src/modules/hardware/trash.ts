/**
 * Валідація рядків WebGL Renderer (виявлення синтетичного шуму / gibberish /
 * зламаної структури ANGLE) та перевірка числових полів середовища.
 */

const GIBBER_BIGRAM_RE =
  /[cC]f|[jJ][bcdfghlmprsty]|[qQ][bcdfghjklmnpsty]|[vV][bfhjkmpt]|[xX][dkrz]|[yY]y|[zZ][fr]|[cCxXzZ]j|[bBfFgGjJkKpPvVqQtTwWyYzZ]q|[cCfFgGjJpPqQwW]v|[jJqQvV]w|[bBcCdDfFgGhHjJkKmMpPqQsSvVwWxXzZ]x|[bBfFhHjJkKmMpPqQ]z/;

const LETTER_CASE_PATTERNS = [
  /[A-Z]{3,}[a-z]/g,
  /[a-z][A-Z]{3,}/g,
  /[a-z][A-Z]{2,}[a-z]/g,
  /[a-z]\d{2,}[a-z]/g,
  /[A-Z]\d{2,}[a-z]/g,
  /[a-z]\d{2,}[A-Z]/g,
];

const ALLOW_GIBBERS = new Set([
  "bz",
  "cf",
  "fx",
  "mx",
  "vb",
  "xd",
  "gx",
  "vm",
  "rx",
  "tx",
  "dx",
  "gl",
  "vk",
  "nv",
  "hd",
  "uhd",
  "kbl",
  "cfl",
  "icl",
  "skl",
  "tgl",
  "adl",
  "rpl",
  "arl",
  "rdna",
  "pcie",
  "nvidiaga",
  "xclipse",
  "llvmpipe",
  "swiftshader",
  "virtualbox",
]);

const KNOWN_GPU_PARTS = [
  "AMD",
  "ANGLE",
  "ASUS",
  "ATI",
  "Adreno",
  "Android Emulator",
  "Apple",
  "Broadcom",
  "D3D11",
  "D3D12",
  "Direct3D",
  "GeForce",
  "Google",
  "Graphics",
  "Intel",
  "Iris",
  "Mali",
  "Mesa",
  "Metal",
  "Microsoft",
  "NVIDIA",
  "OpenGL",
  "Parallels",
  "PowerVR",
  "Qualcomm",
  "Quadro",
  "Radeon",
  "Samsung",
  "SwiftShader",
  "VMware",
  "Vega",
  "VirtualBox",
  "Vulkan",
  "Xe",
  "llvmpipe",
  "Arc",
  "RDNA",
  "GTX",
  "RTX",
  "UHD",
  "HD",
  "Snapdragon",
  "Xclipse",
  "Immortalis",
  "VirGL",
  "Zink",
] as const;

function stripStandardGpuTokens(str: string): string {
  return str
    .replace(/0x[0-9a-f]+/gi, " ")
    .replace(/\b(?:vs|ps)_\d+_\d+\b/gi, " ")
    .replace(/\b(?:Direct3D|D3D)\d+\b/gi, " ")
    .replace(/\b(?:RTX|GTX|RX)\s*\d+\b/gi, " ")
    .replace(/\bM\d+(?:\s+(?:Pro|Max|Ultra))?\b/g, " ")
    .replace(/\bOpenGL(?:\s+ES)?\s*[\d.]+\b/gi, " ")
    .replace(/\b(?:PCIe|x86_64|UHD|RDNA\d*|LLVM|SSE2|Max-Q|Ti|NV|DX|GL|VK|MTL|KBL|CFL|ICL|SKL|TGL|ADL|RPL|ARL|Xe)\b/gi, " ");
}

export function detectGibberish(
  str: string,
  { strict = false }: { strict?: boolean } = {},
): string[] {
  if (!str) return [];

  const cleanedSource = stripStandardGpuTokens(str);
  const letterCaseSequenceGibbers: string[] = [];
  for (const re of LETTER_CASE_PATTERNS) {
    const match = cleanedSource.match(re);
    if (match) {
      letterCaseSequenceGibbers.push(match.join(", "));
    }
  }

  const letterSequenceGibbers: string[] = [];
  const clean = cleanedSource
    .replace(/\d|\W|_/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .split(" ")
    .join("_");
  const chars = [...clean];

  for (let i = 0; i < chars.length - 1; i += 1) {
    const char = chars[i]!;
    const nextChar = chars[i + 1]!;
    if (char !== "_" && nextChar !== "_") {
      const combo = char + nextChar;
      if (GIBBER_BIGRAM_RE.test(combo)) {
        letterSequenceGibbers.push(combo);
      }
    }
  }

  const combined = [
    ...(strict || letterSequenceGibbers.length >= 3 ? letterSequenceGibbers : []),
    ...(strict || letterCaseSequenceGibbers.length >= 4 ? letterCaseSequenceGibbers : []),
  ];

  return Array.from(
    new Set(combined.filter((x) => !ALLOW_GIBBERS.has(x.toLowerCase()))),
  );
}

export type WebGlConfidenceWarning = "extra_spaces" | "broken_angle" | "no_known_parts";

export interface WebGlRendererConfidence {
  knownParts: string[];
  warnings: WebGlConfidenceWarning[];
  gibbers: string[];
  confidence: "high" | "moderate" | "low";
  grade: "A" | "C" | "F";
}

export function evaluateWebGlRendererConfidence(
  renderer: string,
): WebGlRendererConfidence {
  const knownParts = Array.from(
    new Set(
      KNOWN_GPU_PARTS.filter((part) => {
        if (part.length <= 3 && /^[A-Za-z]+$/.test(part)) {
          return new RegExp(`\\b${part}\\b`).test(renderer);
        }
        return renderer.includes(part);
      }),
    ),
  ).sort();

  const hasKnownParts = knownParts.length > 0;
  const hasBlankSpaceNoise = /\s{2,}|^\s|\s$/.test(renderer);
  const hasBrokenAngleStructure =
    /^ANGLE/.test(renderer) && !/^ANGLE \((.+)\)/.test(renderer);

  const warnings: WebGlConfidenceWarning[] = [];
  if (hasBlankSpaceNoise) warnings.push("extra_spaces");
  if (hasBrokenAngleStructure) warnings.push("broken_angle");
  if (!hasKnownParts) warnings.push("no_known_parts");

  const gibbers = detectGibberish(renderer, { strict: true });
  const valid = hasKnownParts && !hasBlankSpaceNoise && !hasBrokenAngleStructure;
  const confidence: "high" | "moderate" | "low" =
    valid && gibbers.length === 0
      ? "high"
      : valid && gibbers.length > 0
        ? "moderate"
        : "low";
  const grade: "A" | "C" | "F" =
    confidence === "high" ? "A" : confidence === "moderate" ? "C" : "F";

  return {
    knownParts,
    warnings,
    gibbers,
    confidence,
    grade,
  };
}
