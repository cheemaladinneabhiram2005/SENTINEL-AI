import { DomainWorkbench } from "../components/UI";

export function ForensicsView() {
  return (
    <DomainWorkbench
      domain="forensics"
      title="Digital Forensics & Artifact Timeline"
      description="Reconstruct scheduled tasks, registry persistence, and volatile memory artifacts."
      defaultTarget="wkst-eng-042"
    />
  );
}
