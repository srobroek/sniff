import { expect, test } from "bun:test";
import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { generateHarnessSkills } from "../../tools/generate-harness-skills.ts";

const repoRoot = resolve(import.meta.dir, "..", "..");
const ompRoot = join(repoRoot, "skills", "sniff");
const generatedRoots = [
	join(repoRoot, ".claude", "skills", "sniff"),
	join(repoRoot, ".agents", "skills", "sniff"),
	join(repoRoot, "dist", "codex", "skills", "sniff"),
] as const;

function generatedMarkdown(): string {
	return generatedRoots
		.flatMap((root) => [
			join(root, "SKILL.md"),
			join(root, "references", "approval-gates.md"),
			join(root, "references", "intake.md"),
		])
		.map((path) => readFileSync(path, "utf8"))
		.join("\n");
}

const CHALLENGE_CHAIN =
	"Send the brief to the first of these that exists: the `refactor-challenger` agent (it ships with the code-challenge plugin), the `adversarial-challenger` agent, or a fresh-context read-only subagent that receives the brief verbatim. For the subagent, record reduced independence in report coverage. Never skip the challenge silently.";

// A tiny authored tree: one line per rewrite rule, so a snapshot shows each target's output.
const FIXTURE_SKILL = [
	"Read skill://sniff/references/adversarial-brief.md.",
	"Launch a `bloodhound` per subtree.",
	`Build the challenge brief from \`./references/adversarial-brief.md\`. ${CHALLENGE_CHAIN} Drop or downgrade refuted findings.`,
	"",
].join("\n");

function createFixture(): string {
	const fixture = mkdtempSync(join(tmpdir(), "sniff-generator-"));
	const source = join(fixture, ".skill-source", "sniff");
	mkdirSync(join(source, "references"), { recursive: true });
	writeFileSync(join(source, "SKILL.md"), FIXTURE_SKILL);
	writeFileSync(join(source, "references", "data.json"), '{"a": "skill://sniff/x"}\n');
	return fixture;
}

function removeFixture(fixture: string): void {
	rmSync(fixture, { recursive: true, force: true });
}

function readTarget(fixture: string, ...target: string[]): string {
	return readFileSync(join(fixture, ...target, "SKILL.md"), "utf8");
}

test("each target rewrites the authored skill its own way and check mode agrees", () => {
	const fixture = createFixture();
	try {
		const result = generateHarnessSkills({ repoRoot: fixture });
		expect(result.files).toBe(2);
		expect(result.targets).toHaveLength(5);
		expect(generateHarnessSkills({ repoRoot: fixture, check: true }).changed).toBe(false);
		expect(readTarget(fixture, "skills", "sniff")).toBe(FIXTURE_SKILL);
		expect(readTarget(fixture, ".claude", "skills", "sniff")).toMatchInlineSnapshot(`
		"Read ./references/adversarial-brief.md.
		Launch an independent scout per subtree.
		Run an independent read-only challenge pass using \`./references/adversarial-brief.md\`. Never skip it silently. Drop or downgrade refuted findings.
		"
		`);
		expect(readTarget(fixture, "dist", "opencode", "skills", "sniff")).toMatchInlineSnapshot(`
		"Read ./references/adversarial-brief.md.
		Launch a \`bloodhound\` per subtree.
		Build the challenge brief from \`./references/adversarial-brief.md\`. ${CHALLENGE_CHAIN} Launch it with the \`subagent\` tool. Drop or downgrade refuted findings.
		"
		`);
		expect(readFileSync(join(fixture, "dist", "codex", "skills", "sniff", "references", "data.json"), "utf8")).toBe(
			'{"a": "skill://sniff/x"}\n',
		);
	} finally {
		removeFixture(fixture);
	}
});

test("generated skills preserve the seven-tool workflow and security gates", () => {
	const skill = readFileSync(join(generatedRoots[0], "SKILL.md"), "utf8");
	const sequence = [
		"sniff_intake",
		"sniff_install_tools",
		"sniff_run_analyzer",
		"sniff_report",
		"sniff_cancel",
	];
	let previousIndex = -1;
	for (const tool of sequence) {
		const index = skill.indexOf(tool);
		expect(index).toBeGreaterThan(previousIndex);
		previousIndex = index;
	}

	const intake = readFileSync(
		join(generatedRoots[0], "references", "intake.md"),
		"utf8",
	);
	for (const axis of ["target", "intent", "objectives", "budget"]) {
		expect(intake).toContain(`- ${axis}`);
	}
	expect(intake).toContain(
		"Keep installation and report saving as separate approvals.",
	);
	expect(intake).toContain(
		"Call `sniff_cancel` if the run ends without a report.",
	);
	expect(skill).toContain("Copy `reportTarget` from `sniff_intake` into `report.target`");
	expect(skill).toContain("Pass the capability and manifest ID to `sniff_report`");
});

test("portable trees describe the challenge pass without naming agents, in the skill and the brief", () => {
	for (const root of generatedRoots) {
		for (const file of ["SKILL.md", join("references", "adversarial-brief.md")]) {
			const text = readFileSync(join(root, file), "utf8");
			expect(text).not.toMatch(/refactor-challenger|adversarial-challenger/);
		}
		const brief = readFileSync(join(root, "references", "adversarial-brief.md"), "utf8");
		expect(brief).toContain("step-6 prompt for an independent read-only challenge reviewer");
		expect(readFileSync(join(root, "SKILL.md"), "utf8")).toContain("Never skip it silently.");
	}
});

test("generated OpenCode skill names the three-step challenger chain", () => {
	const skill = readFileSync(join(repoRoot, "dist", "opencode", "skills", "sniff", "SKILL.md"), "utf8");
	expect(skill).toContain("the `refactor-challenger` agent (it ships with the code-challenge plugin), the `adversarial-challenger` agent, or a fresh-context read-only subagent");
	expect(skill).toContain("record reduced independence in report coverage");
	expect(skill).toContain("Never skip the challenge silently.");
});

test("portable rewrite fails loudly when a challenger phrase drifts from its source", () => {
	const fixture = createFixture();
	try {
		const skillPath = join(fixture, ".skill-source", "sniff", "SKILL.md");
		writeFileSync(skillPath, FIXTURE_SKILL.replace("Never skip the challenge silently.", "Do not skip it."));
		expect(() => generateHarnessSkills({ repoRoot: fixture })).toThrow(/names a challenger agent/);
	} finally {
		removeFixture(fixture);
	}
});

test("generated Codex-family trees are OMP-free", () => {
	const markdown = generatedMarkdown();
	expect(markdown).not.toMatch(/skill:\/\//);
	expect(markdown).not.toMatch(/\b(?:bloodhound|refactor-challenger|adversarial-challenger|TTSR)\b/i);
});

test("generated OMP output preserves its native skill references", () => {
	const skill = readFileSync(join(ompRoot, "SKILL.md"), "utf8");
	expect(skill).toContain("skill://sniff/references/approval-gates.md");
});

test("generated OpenCode tree keeps its subagents and names the OpenCode mechanics", () => {
	const openCodeRoot = join(repoRoot, "dist", "opencode", "skills", "sniff");
	const skill = readFileSync(join(openCodeRoot, "SKILL.md"), "utf8");
	expect(skill).not.toMatch(/skill:\/\//);
	expect(skill).toContain("Launch each `bloodhound` with the `subagent` tool.");
	expect(skill).toContain("Launch it with the `subagent` tool.");
	expect(skill).toContain("absolute path of the matching `references/languages/<lang>.md`");
	expect(skill).toContain("with the `question` tool");
	expect(skill).toContain("OpenCode shows as a permission prompt");
	expect(skill).toContain("- MUST resolve shipped assets through this skill's `references/` directory.");
});
