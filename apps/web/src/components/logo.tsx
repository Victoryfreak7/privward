import type { SVGProps } from "react";

export function PrivWardLogo({
  className = "h-8 w-8",
  ...props
}: SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
      {...props}
    >
      <circle cx="20" cy="20" r="18.75" stroke="currentColor" strokeWidth="1.25" />
      <path
        d="M20 11.5L22.1 17.9L28.5 20L22.1 22.1L20 28.5L17.9 22.1L11.5 20L17.9 17.9L20 11.5Z"
        fill="currentColor"
      />
    </svg>
  );
}
