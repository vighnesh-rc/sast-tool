import { Request, Response } from "express";
import { exec } from "child_process";

export function handleReport(req: Request, res: Response): void {
  const format: string = req.query.format as string;
  // Command injection via a report-generation shell-out.
  exec(`generate-report --format ${format}`, (err, stdout) => {
    res.send(stdout);
  });
}

export function renderProfile(req: Request, res: Response): void {
  const bio: string = req.body.bio;
  const container = document.getElementById("bio")!;
  container.innerHTML = bio; // XSS
}
