export declare const KINDS: readonly string[];
export declare function slugify(name: string): string;
export declare function makeId(kind: string, name: string): string;
export declare function parseId(entityId: string): { kind: string; slug: string };
