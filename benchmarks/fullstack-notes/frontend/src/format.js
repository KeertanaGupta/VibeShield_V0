export function preview(text, max = 40) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}
