/** Valid 9-digit Israeli ID / company number generator (Luhn-mod-10 check digit). */
export const ilId = (base8: string): string => {
  let s = 0;
  for (let i = 0; i < 8; i++) {
    let d = Number(base8[i]) * ((i % 2) + 1);
    if (d > 9) d -= 9;
    s += d;
  }
  return base8 + String((10 - (s % 10)) % 10);
};

/** Same 8 digits with an intentionally invalid check digit. */
export const badIlId = (base8: string): string =>
  base8 + String((Number(ilId(base8)[8]) + 1) % 10);
