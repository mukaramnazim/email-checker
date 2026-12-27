const CHECKLIST_ITEMS = [
  {
    number: "01",
    title: "Check the sender domain",
    description:
      "Scammers copy familiar company names but send mail from lookalike addresses such as fake-bank-alert.example instead of the official domain.",
  },
  {
    number: "02",
    title: "Pause on urgent threats",
    description:
      "Countdown deadlines like '2 hours left' or warnings about frozen accounts and small unpaid fees are designed to rush you past careful checking.",
  },
  {
    number: "03",
    title: "Inspect links independently",
    description:
      "Unencrypted http:// login pages or unfamiliar payment links are common traps. Visit the company directly through a bookmark or official app.",
  },
];

export function SpotGuide() {
  return (
    <section
      id="checklist"
      aria-labelledby="checklist-heading"
      className="border-t border-[#1E2A3D] pt-12"
    >
      <div className="mb-8 max-w-xl">
        <h2
          id="checklist-heading"
          className="text-xl font-semibold tracking-tight text-[#F1F5F9]"
        >
          Three quick checks for any email
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-[#94A3B8]">
          Even before using an automated checker, these three habits catch most
          common phishing attempts.
        </p>
      </div>

      <div className="grid gap-8 md:grid-cols-3 md:gap-10">
        {CHECKLIST_ITEMS.map((item) => (
          <div key={item.number} className="space-y-2.5">
            <span className="font-mono text-xs font-medium tabular-nums text-blue-400">
              {item.number}
            </span>
            <h3 className="text-base font-semibold text-[#F1F5F9]">
              {item.title}
            </h3>
            <p className="text-sm leading-relaxed text-[#94A3B8]">
              {item.description}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
}
