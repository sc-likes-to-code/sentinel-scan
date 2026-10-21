import { cn } from '@/lib/utils'

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'default' | 'outline' | 'ghost' | 'destructive'
  size?: 'default' | 'sm' | 'lg'
}

export function Button({
  className,
  variant = 'default',
  size = 'default',
  ...props
}: ButtonProps) {
  const variantClasses: Record<string, string> = {
    default: 'bg-cyan-600 hover:bg-cyan-700 text-white',
    outline: 'border border-gray-700 text-gray-300 hover:bg-gray-800 bg-transparent',
    ghost: 'hover:bg-gray-800 text-gray-400 bg-transparent border-transparent',
    destructive: 'bg-red-600 hover:bg-red-700 text-white',
  }

  const sizeClasses: Record<string, string> = {
    default: 'h-10 px-4 py-2 text-sm',
    sm: 'h-8 px-3 py-1 text-xs',
    lg: 'h-12 px-6 py-3 text-base',
  }

  return (
    <button
      className={cn(
        'inline-flex items-center justify-center rounded-md font-medium transition-colors',
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500',
        'disabled:pointer-events-none disabled:opacity-50',
        variantClasses[variant] ?? variantClasses.default,
        sizeClasses[size] ?? sizeClasses.default,
        className
      )}
      {...props}
    />
  )
}
