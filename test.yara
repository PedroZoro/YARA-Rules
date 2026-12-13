rule test {
	meta:
		description = "Test rule for detecting process execution"
		author      = "Aditi Jha"
		date        = "2024-06-01"
		version     = "1.0"
	strings:
		$test1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
	condition:
		any of them
}
