@tool
extends EditorPlugin

func _enter_tree() -> void:
	add_autoload_singleton("DagSeal", "res://addons/dagseal/dagseal.gd")

func _exit_tree() -> void:
	remove_autoload_singleton("DagSeal")
