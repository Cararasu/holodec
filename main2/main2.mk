##
## Auto Generated makefile by CodeLite IDE
## any manual changes will be erased      
##
## Debug
ProjectName            :=main2
ConfigurationName      :=Debug
WorkspacePath          :=G:/GNUProg/holodec
ProjectPath            :=G:/GNUProg/holodec/main2
IntermediateDirectory  :=./Debug
OutDir                 := $(IntermediateDirectory)
CurrentFileName        :=
CurrentFilePath        :=
CurrentFileFullPath    :=
User                   :=Thomas
Date                   :=26/07/2020
CodeLitePath           :="C:/Program Files/CodeLite"
LinkerName             :=G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/g++.exe
SharedObjectLinkerName :=G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/g++.exe -shared -fPIC
ObjectSuffix           :=.o
DependSuffix           :=.o.d
PreprocessSuffix       :=.i
DebugSwitch            :=-g 
IncludeSwitch          :=-I
LibrarySwitch          :=-l
OutputSwitch           :=-o 
LibraryPathSwitch      :=-L
PreprocessorSwitch     :=-D
SourceSwitch           :=-c 
OutputFile             :=$(IntermediateDirectory)/$(ProjectName)
Preprocessors          :=
ObjectSwitch           :=-o 
ArchiveOutputSwitch    := 
PreprocessOnlySwitch   :=-E
ObjectsFileList        :="main2.txt"
PCHCompileFlags        :=
MakeDirCommand         :=makedir
RcCmpOptions           := 
RcCompilerName         :=G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/windres.exe
LinkOptions            :=  
IncludePath            :=  $(IncludeSwitch). $(IncludeSwitch). $(IncludeSwitch)../libs/capstone/include $(IncludeSwitch)../libs/elfio/include 
IncludePCH             :=  -include pch.h 
RcIncludePath          := 
Libs                   := $(LibrarySwitch)capstone 
ArLibs                 :=  "capstone" 
LibPath                := $(LibraryPathSwitch). 

##
## Common variables
## AR, CXX, CC, AS, CXXFLAGS and CFLAGS can be overriden using an environment variables
##
AR       := G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/ar.exe rcu
CXX      := G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/g++.exe
CC       := G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/gcc.exe
CXXFLAGS :=  -g -O0 -Wall -std=c++17 $(Preprocessors)
CFLAGS   :=  -g -O0 -Wall $(Preprocessors)
ASFLAGS  := 
AS       := G:/mingw-w64/x86_64-8.1.0-posix-seh-rt_v6-rev0/mingw64/bin/as.exe


##
## User defined environment variables
##
CodeLiteDir:=C:\Program Files\CodeLite
Objects0=$(IntermediateDirectory)/Architecture.cpp$(ObjectSuffix) $(IntermediateDirectory)/DataSource.cpp$(ObjectSuffix) $(IntermediateDirectory)/Disassembler.cpp$(ObjectSuffix) $(IntermediateDirectory)/X86Disassembler.cpp$(ObjectSuffix) $(IntermediateDirectory)/CustomString.cpp$(ObjectSuffix) $(IntermediateDirectory)/Printing.cpp$(ObjectSuffix) $(IntermediateDirectory)/pch.cpp$(ObjectSuffix) $(IntermediateDirectory)/ConstEval.cpp$(ObjectSuffix) $(IntermediateDirectory)/General.cpp$(ObjectSuffix) $(IntermediateDirectory)/File.cpp$(ObjectSuffix) \
	$(IntermediateDirectory)/Parser.cpp$(ObjectSuffix) $(IntermediateDirectory)/main2.cpp$(ObjectSuffix) $(IntermediateDirectory)/IRTranslation.cpp$(ObjectSuffix) 



Objects=$(Objects0) 

##
## Main Build Targets 
##
.PHONY: all clean PreBuild PrePreBuild PostBuild MakeIntermediateDirs
all: $(OutputFile)

$(OutputFile): $(IntermediateDirectory)/.d $(Objects) 
	@$(MakeDirCommand) $(@D)
	@echo "" > $(IntermediateDirectory)/.d
	@echo $(Objects0)  > $(ObjectsFileList)
	$(LinkerName) $(OutputSwitch)$(OutputFile) @$(ObjectsFileList) $(LibPath) $(Libs) $(LinkOptions)

MakeIntermediateDirs:
	@$(MakeDirCommand) "./Debug"


$(IntermediateDirectory)/.d:
	@$(MakeDirCommand) "./Debug"

PreBuild:

# PreCompiled Header
pch.h.gch: pch.h
	$(CXX) $(SourceSwitch) pch.h $(PCHCompileFlags)



##
## Objects
##
$(IntermediateDirectory)/Architecture.cpp$(ObjectSuffix): Architecture.cpp $(IntermediateDirectory)/Architecture.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/Architecture.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/Architecture.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/Architecture.cpp$(DependSuffix): Architecture.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/Architecture.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/Architecture.cpp$(DependSuffix) -MM Architecture.cpp

$(IntermediateDirectory)/Architecture.cpp$(PreprocessSuffix): Architecture.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/Architecture.cpp$(PreprocessSuffix) Architecture.cpp

$(IntermediateDirectory)/DataSource.cpp$(ObjectSuffix): DataSource.cpp $(IntermediateDirectory)/DataSource.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/DataSource.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/DataSource.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/DataSource.cpp$(DependSuffix): DataSource.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/DataSource.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/DataSource.cpp$(DependSuffix) -MM DataSource.cpp

$(IntermediateDirectory)/DataSource.cpp$(PreprocessSuffix): DataSource.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/DataSource.cpp$(PreprocessSuffix) DataSource.cpp

$(IntermediateDirectory)/Disassembler.cpp$(ObjectSuffix): Disassembler.cpp $(IntermediateDirectory)/Disassembler.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/Disassembler.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/Disassembler.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/Disassembler.cpp$(DependSuffix): Disassembler.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/Disassembler.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/Disassembler.cpp$(DependSuffix) -MM Disassembler.cpp

$(IntermediateDirectory)/Disassembler.cpp$(PreprocessSuffix): Disassembler.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/Disassembler.cpp$(PreprocessSuffix) Disassembler.cpp

$(IntermediateDirectory)/X86Disassembler.cpp$(ObjectSuffix): X86Disassembler.cpp $(IntermediateDirectory)/X86Disassembler.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/X86Disassembler.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/X86Disassembler.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/X86Disassembler.cpp$(DependSuffix): X86Disassembler.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/X86Disassembler.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/X86Disassembler.cpp$(DependSuffix) -MM X86Disassembler.cpp

$(IntermediateDirectory)/X86Disassembler.cpp$(PreprocessSuffix): X86Disassembler.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/X86Disassembler.cpp$(PreprocessSuffix) X86Disassembler.cpp

$(IntermediateDirectory)/CustomString.cpp$(ObjectSuffix): CustomString.cpp $(IntermediateDirectory)/CustomString.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/CustomString.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/CustomString.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/CustomString.cpp$(DependSuffix): CustomString.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/CustomString.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/CustomString.cpp$(DependSuffix) -MM CustomString.cpp

$(IntermediateDirectory)/CustomString.cpp$(PreprocessSuffix): CustomString.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/CustomString.cpp$(PreprocessSuffix) CustomString.cpp

$(IntermediateDirectory)/Printing.cpp$(ObjectSuffix): Printing.cpp $(IntermediateDirectory)/Printing.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/Printing.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/Printing.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/Printing.cpp$(DependSuffix): Printing.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/Printing.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/Printing.cpp$(DependSuffix) -MM Printing.cpp

$(IntermediateDirectory)/Printing.cpp$(PreprocessSuffix): Printing.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/Printing.cpp$(PreprocessSuffix) Printing.cpp

$(IntermediateDirectory)/pch.cpp$(ObjectSuffix): pch.cpp $(IntermediateDirectory)/pch.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/pch.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/pch.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/pch.cpp$(DependSuffix): pch.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/pch.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/pch.cpp$(DependSuffix) -MM pch.cpp

$(IntermediateDirectory)/pch.cpp$(PreprocessSuffix): pch.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/pch.cpp$(PreprocessSuffix) pch.cpp

$(IntermediateDirectory)/ConstEval.cpp$(ObjectSuffix): ConstEval.cpp $(IntermediateDirectory)/ConstEval.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/ConstEval.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/ConstEval.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/ConstEval.cpp$(DependSuffix): ConstEval.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/ConstEval.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/ConstEval.cpp$(DependSuffix) -MM ConstEval.cpp

$(IntermediateDirectory)/ConstEval.cpp$(PreprocessSuffix): ConstEval.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/ConstEval.cpp$(PreprocessSuffix) ConstEval.cpp

$(IntermediateDirectory)/General.cpp$(ObjectSuffix): General.cpp $(IntermediateDirectory)/General.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/General.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/General.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/General.cpp$(DependSuffix): General.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/General.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/General.cpp$(DependSuffix) -MM General.cpp

$(IntermediateDirectory)/General.cpp$(PreprocessSuffix): General.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/General.cpp$(PreprocessSuffix) General.cpp

$(IntermediateDirectory)/File.cpp$(ObjectSuffix): File.cpp $(IntermediateDirectory)/File.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/File.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/File.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/File.cpp$(DependSuffix): File.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/File.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/File.cpp$(DependSuffix) -MM File.cpp

$(IntermediateDirectory)/File.cpp$(PreprocessSuffix): File.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/File.cpp$(PreprocessSuffix) File.cpp

$(IntermediateDirectory)/Parser.cpp$(ObjectSuffix): Parser.cpp $(IntermediateDirectory)/Parser.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/Parser.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/Parser.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/Parser.cpp$(DependSuffix): Parser.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/Parser.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/Parser.cpp$(DependSuffix) -MM Parser.cpp

$(IntermediateDirectory)/Parser.cpp$(PreprocessSuffix): Parser.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/Parser.cpp$(PreprocessSuffix) Parser.cpp

$(IntermediateDirectory)/main2.cpp$(ObjectSuffix): main2.cpp $(IntermediateDirectory)/main2.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/main2.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/main2.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/main2.cpp$(DependSuffix): main2.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/main2.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/main2.cpp$(DependSuffix) -MM main2.cpp

$(IntermediateDirectory)/main2.cpp$(PreprocessSuffix): main2.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/main2.cpp$(PreprocessSuffix) main2.cpp

$(IntermediateDirectory)/IRTranslation.cpp$(ObjectSuffix): IRTranslation.cpp $(IntermediateDirectory)/IRTranslation.cpp$(DependSuffix)
	$(CXX) $(IncludePCH) $(SourceSwitch) "G:/GNUProg/holodec/main2/IRTranslation.cpp" $(CXXFLAGS) $(ObjectSwitch)$(IntermediateDirectory)/IRTranslation.cpp$(ObjectSuffix) $(IncludePath)
$(IntermediateDirectory)/IRTranslation.cpp$(DependSuffix): IRTranslation.cpp
	@$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) -MG -MP -MT$(IntermediateDirectory)/IRTranslation.cpp$(ObjectSuffix) -MF$(IntermediateDirectory)/IRTranslation.cpp$(DependSuffix) -MM IRTranslation.cpp

$(IntermediateDirectory)/IRTranslation.cpp$(PreprocessSuffix): IRTranslation.cpp
	$(CXX) $(CXXFLAGS) $(IncludePCH) $(IncludePath) $(PreprocessOnlySwitch) $(OutputSwitch) $(IntermediateDirectory)/IRTranslation.cpp$(PreprocessSuffix) IRTranslation.cpp


-include $(IntermediateDirectory)/*$(DependSuffix)
##
## Clean
##
clean:
	$(RM) -r ./Debug/
	$(RM) pch.h.gch


