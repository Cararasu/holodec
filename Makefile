.PHONY: clean All

All:
	@echo "----------Building project:[ main2 - Debug ]----------"
	@cd "main2" && "$(MAKE)" -f  "main2.mk" pch.h.gch && "$(MAKE)" -f  "main2.mk"
clean:
	@echo "----------Cleaning project:[ main2 - Debug ]----------"
	@cd "main2" && "$(MAKE)" -f  "main2.mk" clean
