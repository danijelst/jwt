import { describe, expect, test } from "bun:test";
import { fieldKind, fromFieldText, initialJson, toFieldText } from "./claimFields.ts";
import { minifyJson, readFields, removeField, setFieldJson } from "./json.ts";

describe("top-level fields", () => {
  const text = '{"id":12345678901234567890,"a":{"id":[1,{"b":2}]},"2":"x","1":[]}';

  test("reading keeps order and digits", () => {
    expect([...readFields(text)]).toEqual([
      ["id", "12345678901234567890"],
      ["a", '{"id":[1,{"b":2}]}'],
      ["2", '"x"'],
      ["1", "[]"],
    ]);
    expect(readFields(" { } ").size).toBe(0);
  });

  test("setting does not round large numbers", () => {
    expect(minifyJson(setFieldJson(text, "a", "98765432109876543210"))).toBe(
      '{"id":12345678901234567890,"a":98765432109876543210,"2":"x","1":[]}',
    );
    expect(minifyJson(setFieldJson("{}", "a", "1"))).toBe('{"a":1}');
  });

  test("removing leaves the rest untouched", () => {
    expect(minifyJson(removeField(text, "a"))).toBe('{"id":12345678901234567890,"2":"x","1":[]}');
    expect(minifyJson(removeField(text, "id"))).toBe('{"a":{"id":[1,{"b":2}]},"2":"x","1":[]}');
    expect(minifyJson(removeField('{"a":1}', "a"))).toBe("{}");
  });

  test("repeated names: the last one counts, removing deletes all", () => {
    const twice = '{"a":1,"b":2,"a":3}';
    expect(readFields(twice).get("a")).toBe("3");
    expect(minifyJson(setFieldJson(twice, "a", "4"))).toBe('{"a":1,"b":2,"a":4}');
    expect(minifyJson(removeField(twice, "a"))).toBe('{"b":2}');
  });
});

describe("form fields", () => {
  test("the kind follows from name and value", () => {
    expect(fieldKind("exp", "1")).toBe("time");
    expect(fieldKind("exp", '"1"')).toBe("time");
    expect(fieldKind("sub", '"1"')).toBe("text");
    expect(fieldKind("n", "1")).toBe("number");
    expect(fieldKind("ok", "false")).toBe("boolean");
    expect(fieldKind("aud", '["a","b"]')).toBe("list");
    for (const json of ["null", "{}", "[1]", '["a",""]', '["a\\nb"]']) expect(fieldKind("x", json)).toBe("json");
  });

  test("values survive display and input", () => {
    for (const json of ["1798667632", '"a \\"b\\"\\nc"', "12345678901234567890", '["a","b c"]', "[]", '{"a":[1]}']) {
      const kind = json === "1798667632" ? "time" : fieldKind("x", json);
      expect(fromFieldText(kind, toFieldText(kind, json))).toBe(json);
    }
  });

  test("times are written the way browsers normalize them", () => {
    expect(toFieldText("time", String(new Date(2027, 5, 1, 9, 5, 0).getTime() / 1000))).toBe("2027-06-01T09:05");
    expect(toFieldText("time", String(new Date(2027, 5, 1, 9, 5, 7).getTime() / 1000))).toBe("2027-06-01T09:05:07");
  });

  test("times outside the date field stay empty", () => {
    for (const json of ["1798667632000", "1e300", '"1798667632"', "null"]) expect(toFieldText("time", json)).toBe("");
  });

  test("invalid input gives no value", () => {
    expect(fromFieldText("time", "")).toBeNull();
    for (const text of ["", "1.", "abc", '"1"', "[1]"]) expect(fromFieldText("number", text)).toBeNull();
    expect(fromFieldText("json", '{"a":')).toBeNull();
  });

  test("new claims get a fitting starting value", () => {
    expect(initialJson("exp", "text", 1000.7)).toBe("4600");
    expect(initialJson("iat", "text", 1000.7)).toBe("1000");
    for (const kind of ["text", "number", "boolean", "list"] as const) expect(fieldKind("x", initialJson("x", kind, 0))).toBe(kind);
  });
});
