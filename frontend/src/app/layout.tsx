import "./globals.css";

export const metadata = {
  title: "Agentic AI | Autonomous SOC Platform",
  description:
    "AI-native Security Operations Center platform with deterministic detection, multi-agent investigations, and human oversight.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased bg-[#070b13] text-[#f8fafc]">
        {children}
      </body>
    </html>
  );
}
