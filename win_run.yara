rule run {
	meta:
		description = "Detects the execution of a process"
		author      = "Aditi Jha"
		date        = "2024-06-01"
		version     = "1.0"
	strings:
		$run1 = "run" nocase
		$run2 = "execute" nocase
		$run3 = "start" nocase
	condition:
		any of them
}
