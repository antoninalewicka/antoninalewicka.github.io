import { getCollection } from "astro:content";
import type { APIRoute } from "astro";
import { getAllPosts } from "@/data/post";
import { siteConfig } from "@/site.config";

export const GET: APIRoute = async () => {
	const baseUrl = siteConfig.url.replace(/\/$/, "");
	const posts = (await getAllPosts()).sort(
		(a, b) => b.data.publishDate.valueOf() - a.data.publishDate.valueOf(),
	);
	const notes = (await getCollection("note")).sort(
		(a, b) => b.data.publishDate.valueOf() - a.data.publishDate.valueOf(),
	);

	const lines: string[] = [
		`# ${siteConfig.title}`,
		"",
		`> ${siteConfig.description}`,
		"",
		`Author: ${siteConfig.author} (${baseUrl}/about/)`,
		"",
		"## Posts",
		"",
		...posts.map((post) => {
			const url = `${baseUrl}/posts/${post.id}/`;
			const desc = post.data.description ? `: ${post.data.description}` : "";
			return `- [${post.data.title}](${url})${desc}`;
		}),
	];

	if (notes.length > 0) {
		lines.push(
			"",
			"## Notes",
			"",
			...notes.map((note) => {
				const url = `${baseUrl}/notes/${note.id}/`;
				const desc = note.data.description ? `: ${note.data.description}` : "";
				return `- [${note.data.title}](${url})${desc}`;
			}),
		);
	}

	lines.push(
		"",
		"## Feeds & Info",
		"",
		`- [About](${baseUrl}/about/)`,
		`- [Blog RSS](${baseUrl}/rss.xml)`,
		`- [Notes RSS](${baseUrl}/notes/rss.xml)`,
		`- [Sitemap](${baseUrl}/sitemap-index.xml)`,
		"",
	);

	return new Response(lines.join("\n"), {
		headers: {
			"Content-Type": "text/plain; charset=utf-8",
		},
	});
};
