import type { SVGProps } from "react";

export function PrivWardLogo({ className = "h-6 w-6", ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 28 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
      {...props}
    >
      <path
        d="M14 2.5L4.5 6.4V13.1C4.5 19.2 8.55 24.4 14 26C19.45 24.4 23.5 19.2 23.5 13.1V6.4L14 2.5Z"
        fill="#0d1d2c"
        stroke="#10b981"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M10.5 14.1L12.9 16.5L17.8 11.4"
        stroke="#34d399"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
